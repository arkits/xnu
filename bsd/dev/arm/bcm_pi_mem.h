/*
 * tvpi: what the Pi 4's memory and caches do for the processors, on the serial console. QEMU has neither, so this is
 * how a figure made there (tools/glcost) is held against the board. Included by bcm_usb_kbd.h.
 *
 * Boot-arg pmu=1 (or 2: and user code may read the counters, for userland/eagl's glpmu=1):
 *   once      the control registers that decide what is cached and how (and with 4 added, the A72's own ones);
 *   every 10 s how long one load takes with 16 KB to 4 MB in use, and what the processors' counters say: instructions
 *             a cycle, and how many of the L1 caches' misses the L2 answers. (The 4 MB chain is about 25 ms' work.)
 */
#include <kern/sched_prim.h>
typedef void (*pm_fn)(void *);
extern unsigned int cpu_broadcast_xcall(uint32_t *, boolean_t, pm_fn, void *);

#define PM_CPUS     4
#define PM_EVENTS   6
/* instructions; L1I, L1D refills; L2 accesses, refills; page-table walks (the A72's DTLB refills, an L1 matter) */
static const uint32_t pm_events[PM_EVENTS] = { 0x08, 0x01, 0x03, 0x16, 0x17, 0x05 };
static int pm_on = -1;
static uint32_t pm_last[PM_CPUS][PM_EVENTS];
static uint64_t pm_last_cycles[PM_CPUS];
static uint64_t pm_sum[PM_EVENTS], pm_cycles, pm_sample_at, pm_report_at;
static bool pm_set[PM_CPUS];
static uint64_t *pm_chain;
#define PM_CHAIN_BYTES (4U << 20)

#define PM_READ(reg) ({ uint64_t v_; __asm__ volatile ("mrs %0, " reg : "=r"(v_)); v_; })
#define PM_WRITE(reg, v) __asm__ volatile ("msr " reg ", %0" :: "r"((uint64_t)(v)))

/* On each processor, interrupts off. */
static void
pm_sample(void *arg)
{
	unsigned cpu = (unsigned)cpu_number();

	if (cpu < PM_CPUS) {
		if (!pm_set[cpu]) {
			PM_WRITE("PMCR_EL0", (PM_READ("PMCR_EL0") | 1 | 1ULL << 6) & ~(1ULL << 3 | 1ULL << 5));
			PM_WRITE("PMCCFILTR_EL0", 0);
			for (unsigned i = 0; i < PM_EVENTS; i++) {
				PM_WRITE("PMSELR_EL0", i);
				__asm__ volatile ("isb");
				PM_WRITE("PMXEVTYPER_EL0", pm_events[i]);
			}
			PM_WRITE("PMCNTENSET_EL0", 1ULL << 31 | ((1U << PM_EVENTS) - 1));
			PM_WRITE("PMUSERENR_EL0", (pm_on & 2) ? 0xd : 0);        /* EN, CR, ER */
			__asm__ volatile ("isb");
		}
		for (unsigned i = 0; i < PM_EVENTS; i++) {
			uint32_t now;

			PM_WRITE("PMSELR_EL0", i);
			__asm__ volatile ("isb");
			now = (uint32_t)PM_READ("PMXEVCNTR_EL0");
			if (pm_set[cpu]) {
				os_atomic_add(&pm_sum[i], (uint64_t)(now - pm_last[cpu][i]), relaxed);
			}
			pm_last[cpu][i] = now;
		}
		uint64_t cycles = PM_READ("PMCCNTR_EL0");
		if (pm_set[cpu]) {
			os_atomic_add(&pm_cycles, cycles - pm_last_cycles[cpu], relaxed);
		}
		pm_last_cycles[cpu] = cycles;
		pm_set[cpu] = true;
	}
	if (os_atomic_dec((uint32_t *)arg, relaxed) == 0) {
		thread_wakeup((event_t)arg);
	}
}

/* Tenths of a nanosecond for one load, each at an address the last one gave, all over BYTES. */
static unsigned
pm_load_time(unsigned bytes, unsigned steps)
{
	const unsigned lines = bytes / 64;
	uint32_t seed = 12345;
	uint64_t *at = pm_chain;

	/* one cycle through every line, in no order a prefetcher would guess (Sattolo's shuffle) */
	for (unsigned i = 0; i < lines; i++) {
		pm_chain[i * 8] = i;
	}
	for (unsigned i = lines - 1; i > 0; i--) {
		seed = seed * 1664525 + 1013904223;
		unsigned j = (unsigned)(((uint64_t)seed * i) >> 32);
		uint64_t t = pm_chain[i * 8];
		pm_chain[i * 8] = pm_chain[j * 8];
		pm_chain[j * 8] = t;
	}
	for (unsigned i = 0; i < lines; i++) {
		pm_chain[i * 8] = (uint64_t)&pm_chain[pm_chain[i * 8] * 8];
	}
	for (unsigned i = 0; i < MIN(lines, steps); i++) {
		at = (uint64_t *)*(volatile uint64_t *)at;
	}
	uint64_t t0 = mach_absolute_time(), ns;
	for (unsigned i = 0; i < steps; i++) {
		at = (uint64_t *)*(volatile uint64_t *)at;
	}
	uint64_t t1 = mach_absolute_time();
	absolutetime_to_nanoseconds(t1 - t0, &ns);
	return at == NULL ? 0 : (unsigned)(ns * 10 / steps);
}

static void
pm_report(void)
{
	static const unsigned sizes[] = { 16, 128, 512, 4096 };         /* KB */
	uint64_t now = mach_absolute_time();
	char line[300];
	int n;

	if (pm_on < 0) {
		pm_on = 0;
		(void)PE_parse_boot_argn("pmu", &pm_on, sizeof(pm_on));
		if (pm_on) {
			printf("pmu: MIDR_EL1 %llx, TCR_EL1 %llx, CLIDR_EL1 %llx, CTR_EL0 %llx, PMCR_EL0 %llx\n", PM_READ("MIDR_EL1"),
			    PM_READ("TCR_EL1"), PM_READ("CLIDR_EL1"), PM_READ("CTR_EL0"), PM_READ("PMCR_EL0"));
			if (pm_on & 4) {
				/* (the A72's own: whether EL1 may read them is up to the firmware, and a refusal is a panic) */
				printf("pmu: L2CTLR_EL1 %llx, L2ECTLR_EL1 %llx, CPUECTLR_EL1 %llx, CPUACTLR_EL1 %llx\n",
				    PM_READ("S3_1_C11_C0_2"), PM_READ("S3_1_C11_C0_3"), PM_READ("S3_1_C15_C2_1"),
				    PM_READ("S3_1_C15_C2_0"));
			}
			pm_chain = kalloc_data(PM_CHAIN_BYTES, Z_WAITOK | Z_ZERO);
		}
	}
	if (!pm_on || now < pm_sample_at) {
		return;
	}
	pm_sample_at = now + uk_ms(1000);       /* (the counters are 32 bits: often enough that none goes round twice) */
	uint32_t left = 0;
	cpu_broadcast_xcall(&left, TRUE, pm_sample, &left);
	if (now < pm_report_at) {
		return;
	}
	if (pm_report_at != 0 && pm_cycles != 0) {
		const uint64_t *s = pm_sum;
		uint64_t misses = s[1] + s[2];

		printf("pmu: 10 s: %llu M cycles, %llu M instructions (%llu.%02llu a cycle); L1I refills %llu K, L1D %llu K; L2: %llu K "
		    "accesses, %llu K refills (%llu%%); DTLB refills %llu K; a thousand instructions: %llu L1 refills, %llu L2\n",
		    pm_cycles / 1000000, s[0] / 1000000, s[0] / pm_cycles, s[0] * 100 / pm_cycles % 100, s[1] / 1000, s[2] / 1000,
		    s[3] / 1000, s[4] / 1000, s[3] ? s[4] * 100 / s[3] : 0, s[5] / 1000, s[0] ? misses * 1000 / s[0] : 0,
		    s[0] ? s[4] * 1000 / s[0] : 0);
	}
	bzero(pm_sum, sizeof(pm_sum));
	pm_cycles = 0;
	pm_report_at = now + uk_ms(10000);
	if (pm_chain != NULL) {
		n = snprintf(line, sizeof(line), "pmu: one load, by the memory in use:");
		for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
			unsigned t = pm_load_time(sizes[i] * 1024, 8000);
			n += snprintf(line + n, sizeof(line) - (size_t)n, " %u KB %u.%u ns;", sizes[i], t / 10, t % 10);
		}
		printf("%s\n", line);
	}
}
