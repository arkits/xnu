/*
 * MiniHEVC: the Raspberry Pi 4's HEVC decoder, for the decoder plug-in in rpi-xnu's userland/hevc. What Linux's driver
 * (hevc_d) says about the hardware is what is known of it; the code is this project's own.
 *
 * The decoder is told of a picture by a list of register writes, which it reads from memory: slices' headers in its own
 * terms, and where their bytes are. Phase 1 does the arithmetic code of all of them, and leaves blocks and coefficients in
 * memory; phase 2 makes the picture of those. An interrupt ends each. Phase 1 may find its memory too small: it is given
 * more, and begins again. The plug-in makes the list; here it is copied, with every register and address in it checked
 * (BCM2711HEVC.h, which the Mac's tests share), and all memory the decoder touches is the kernel's.
 *
 *   frames   pixels in columns 128 bytes wide, in one piece each, mapped by the program to read. Cached, as programs read
 *            them all; what the caches have of a frame is forgotten when the decoder has written it
 *   a connection has memory for one size of picture. One decoder is there for all of them, a picture at a time
 *
 * The hardware is not touched before a program first asks for it (kHEVCConfigure): its clock on, its registers looked at,
 * each step told on the console first, so that a step that stops the machine is the last line. If it does not answer, all
 * later calls say so at once, and films are decoded by the processor.
 *
 * boot-arg hevc=0: no service. hevc_break=1: every tenth picture reported as failed; 2: no interrupts; 4: the caches left alone (for tests).
 * QEMU has the decoder with patches/qemu-pi4-hevc.patch and tools/hevc's model.
 */

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <kern/clock.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <pexpert/arm64/board_config.h>
#include <sys/param.h>
#include "MiniDrivers.h"
#include "BCM2711HEVC.h"

#if defined(ARM64_BOARD_CONFIG_BCM2711)

#include "arm/BCM2711InterruptController.h"

extern "C" {
vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);
bool bcm2711_fw_property(uint32_t * words, unsigned count);     /* bsd/dev/arm/bcm_usb_root.h */
void hakios_tl(const char * format, ...) __printflike(1, 2);
extern int proc_selfpid(void);
extern void proc_name(int pid, char * buf, int size);
}

#define HEVC_PHYS       0xfeb00000ULL   /* (Linux's bcm2711-rpi.dtsi, bus 0x7eb00000) */
#define HEVC_INT        0x10000         /* the interrupts' register, after the decoder's */
#define HEVC_SPI        98

#define INT_PHASE1      (1U << 0)       /* came; a 1 written clears it */
#define INT_PHASE1_ON   (1U << 2)
#define INT_PHASE2      (1U << 4)
#define INT_PHASE2_ON   (1U << 6)
#define INT_ZERO        0x000ff800U     /* to be written as 0 */

#define H_STATUS        0x38
#define H_STATUS_COEFF  (1U << 3)       /* phase 1's memory is full: for coefficients; for blocks */
#define H_STATUS_PU     (1U << 4)
#define H_VERSION       0x3c
#define H_LIST_LENGTH   0x70
#define H_LIST_DONE     0x74

enum {
	kClockHEVC = 11,                /* the firmware's number for it */
	kPatienceMs = 1000,             /* no picture takes a tenth of that */
	kMostPhase1 = 96 << 20,
};

/* Memory in one piece that the decoder reaches */
struct HEVCMemory {
	IOBufferMemoryDescriptor * memory;
	uint8_t * at;
	uint64_t physical;
	size_t size;
};

static IOLock * gLock;                  /* the decoder, and everything here */
static IOSimpleLock * gLine;            /* the interrupts' register: one taker of each */
static vm_offset_t gRegisters;
static IOService * gInterruptNub;
static uint32_t gCame;                  /* INT_PHASE1, INT_PHASE2: not waited for yet */
static bool gTried, gWorks;
static uint32_t gHz, gBreak;
static unsigned gUsers;
static uint32_t gInterrupts, gPolls;    /* ever; polls: phases whose end was read, not told */
static HEVCMemory gPU, gCoefficients;   /* from phase 1 to phase 2; as large as any picture has needed so far */
static struct {
	uint64_t pictures, failed, interrupts, polled, us[2], most[2], bytes, commands, since;
	unsigned grown;
} gStat;

static inline uint32_t
rd(uint32_t offset)
{
	return *(volatile uint32_t *) (gRegisters + offset);
}

static inline void
wr(uint32_t offset, uint32_t value)
{
	*(volatile uint32_t *) (gRegisters + offset) = value;
}

static uint64_t
microseconds(void)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / NSEC_PER_USEC;
}

static bool
memoryNew(HEVCMemory * m, size_t size)
{
	size = round_page(size);
	m->memory = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous,
	    size, 0x00000000fffff000ULL);
	if (m->memory == NULL) {
		bzero(m, sizeof(*m));
		return false;
	}
	m->at = (uint8_t *) m->memory->getBytesNoCopy();
	m->physical = m->memory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone);
	m->size = size;
	bzero(m->at, size);
	FlushPoC_DcacheRegion((vm_offset_t) m->at, size);
	return true;
}

static void
memoryFree(HEVCMemory * m)
{
	OSSafeReleaseNULL(m->memory);
	bzero(m, sizeof(*m));
}

/* ---- The hardware ---- */

static bool
fwClock(uint32_t tag, uint32_t * value)
{
	uint32_t m[9] = { sizeof(m), 0, tag, 12, 0, kClockHEVC, *value, 0, 0 };

	if (!bcm2711_fw_property(m, 9) || !(m[4] & 0x80000000U)) {
		return false;
	}
	*value = m[6];
	return true;
}

/*
 * What has come, taken down; also asked while waiting, should an interrupt be lost. (Under a lock: a processor that asks as
 * another has the interrupt would else take the same one again, and the next picture's wait would be over before it began.)
 */
static uint32_t
interruptsTake(void)
{
	const IOInterruptState state = IOSimpleLockLockDisableInterrupt(gLine);
	const uint32_t now = rd(HEVC_INT), came = now & (INT_PHASE1 | INT_PHASE2);

	if (came != 0) {
		wr(HEVC_INT, now & ~INT_ZERO);
		(void) rd(HEVC_INT);            /* (the line is down before the interrupt controller looks at it again) */
		OSBitOrAtomic(came, &gCame);
	}
	IOSimpleLockUnlockEnableInterrupt(gLine, state);
	return came;
}

static void
interrupt(OSObject *, void *, IOService *, int)
{
	gStat.interrupts++;
	gInterrupts++;
	if (interruptsTake() != 0) {
		thread_wakeup((event_t) &gCame);
	}
}

static bool
waitFor(uint32_t what)
{
	const uint64_t from = microseconds();
	const uint32_t every = gInterrupts == 0 && gPolls >= 8 ? 1 : 20;        /* ms */

	for (;;) {
		assert_wait_timeout((event_t) &gCame, THREAD_UNINT, every, NSEC_PER_MSEC);
		if (gCame & what) {
			clear_wait(current_thread(), THREAD_AWAKENED);
			break;
		}
		if (thread_block(THREAD_CONTINUE_NULL) == THREAD_TIMED_OUT && !(gCame & what)) {
			if (interruptsTake() & what) {
				gStat.polled++;
				if (++gPolls == 8) {
					hakios_tl("hevc: the end of a phase was read 8 times, not told by an interrupt (%u of those so far)\n", gInterrupts);
				}
				break;
			}
		}
		if (microseconds() - from > kPatienceMs * 1000ULL) {
			return false;
		}
	}
	OSBitAndAtomic(~what, &gCame);
	return true;
}

static void
clockSet(bool on)
{
	uint32_t state = on, hz = gHz;

	if (on) {
		(void) fwClock(0x00038001, &state);
		(void) fwClock(0x00038002, &hz);
	} else {
		(void) fwClock(0x00038001, &state);
	}
}

/* With gLock: the first time a program wants the decoder */
static bool
bringUp(void)
{
	uint32_t state = 0, rate = 0, max = 0;

	if (gTried) {
		return gWorks;
	}
	gTried = true;
	const bool haveMax = fwClock(0x00030004, &max);
	(void) fwClock(0x00030001, &state);
	(void) fwClock(0x00030002, &rate);
	hakios_tl("hevc: the firmware's clock for the decoder: state %x, %u Hz, at most %u Hz%s\n", state, rate, max, haveMax ? "" : " (no answer)");
	if (!haveMax || max == 0) {
		return false;
	}
	gHz = max;
	clockSet(true);
	(void) fwClock(0x00030001, &state);
	(void) fwClock(0x00030002, &rate);
	hakios_tl("hevc: clock on: state %x, %u Hz; reading the decoder's registers\n", state, rate);
	gRegisters = ml_io_map(HEVC_PHYS, HEVC_INT + 0x1000);
	if (gRegisters == 0) {
		return false;
	}
	const uint32_t version = rd(H_VERSION), status = rd(H_STATUS), line = rd(HEVC_INT);
	wr(HEVC_INT, INT_PHASE1_ON | INT_PHASE2_ON);
	const uint32_t pending = rd(HEVC_INT);
	wr(HEVC_INT, pending & ~INT_ZERO);
	hakios_tl("hevc: version %08x, status %08x; interrupts %08x, then %08x, now %08x\n", version, status, line, pending, rd(HEVC_INT));
	if ((rd(HEVC_INT) & (INT_PHASE1_ON | INT_PHASE2_ON)) != (INT_PHASE1_ON | INT_PHASE2_ON)) {
		hakios_tl("hevc: the interrupts' register does not hold what is written to it: no decoder\n");
		return false;
	}

	mach_timespec_t patience = { 5, 0 };
	BCM2711InterruptController * controller = OSDynamicCast(BCM2711InterruptController,
	    IOService::waitForService(IOService::serviceMatching("BCM2711InterruptController"), &patience));
	const OSSymbol * name = controller != NULL ? IODTInterruptControllerName(controller->getProvider()) : NULL;
	const bcm2711_irq_spec spec = { 32 + HEVC_SPI, kIOInterruptTypeLevel, 0xa0, 0 };
	IOService * nub = new IOService;
	OSArray * controllers = OSArray::withCapacity(1), * specifiers = OSArray::withCapacity(1);
	OSData * data = OSData::withBytes(&spec, sizeof(spec));
	const bool ok = !(gBreak & 2) && name != NULL && nub != NULL && nub->init() && controllers != NULL && specifiers != NULL && data != NULL &&
	    controllers->setObject(name) && specifiers->setObject(data) && nub->setProperty(gIOInterruptControllersKey, controllers) &&
	    nub->setProperty(gIOInterruptSpecifiersKey, specifiers) &&
	    nub->registerInterrupt(0, NULL, &interrupt, NULL) == kIOReturnSuccess &&
	    nub->enableInterrupt(0) == kIOReturnSuccess;
	OSSafeReleaseNULL(controllers);
	OSSafeReleaseNULL(specifiers);
	OSSafeReleaseNULL(data);
	OSSafeReleaseNULL(name);
	if (ok) {
		gInterruptNub = nub;
	} else {
		hakios_tl("hevc: no interrupt: its register is read instead\n");
		OSSafeReleaseNULL(nub);
	}
	gWorks = true;
	return true;
}

static void
writeRegister(void *, uint32_t address, uint32_t value)
{
	wr(address, value);
}

/* ---- A connection ---- */

class MiniHEVC : public IOService
{
	OSDeclareDefaultStructors(MiniHEVC);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(MiniHEVC, IOService);

bool
MiniHEVC::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "MiniHEVCUserClient");
	setName("MiniHEVC");
	registerService();
	return true;
}

class MiniHEVCUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(MiniHEVCUserClient);

	struct hevc_layout fLayout;
	HEVCMemory fFrames[HEVC_MOST_FRAMES], fMotion[HEVC_MOST_FRAMES], fStream, fWanted, fList;
	uint32_t fCount, fRoom;         /* frames; commands */
	bool fConfigured, fClosed;
	char fName[32];

	IOReturn configure(struct tvpi_hevc_configure * c);
	IOReturn decode(struct tvpi_hevc_decode * d);
	IOReturn run(const struct hevc_run * r, struct tvpi_hevc_decode * d);
	void drop(void);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual void free(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientMemoryForType(UInt32 type, IOOptionBits * options, IOMemoryDescriptor ** memory) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments * args,
	    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(MiniHEVCUserClient, IOUserClient);

bool
MiniHEVCUserClient::start(IOService * provider)
{
	proc_name(proc_selfpid(), fName, sizeof(fName));
	return IOUserClient::start(provider);
}

/* With gLock */
void
MiniHEVCUserClient::drop(void)
{
	for (unsigned i = 0; i < HEVC_MOST_FRAMES; i++) {
		memoryFree(&fFrames[i]);
		memoryFree(&fMotion[i]);
	}
	memoryFree(&fStream);
	memoryFree(&fWanted);
	memoryFree(&fList);
	if (fConfigured && --gUsers == 0) {
		memoryFree(&gPU);
		memoryFree(&gCoefficients);
		clockSet(false);
	}
	fConfigured = false;
}

IOReturn
MiniHEVCUserClient::configure(struct tvpi_hevc_configure * c)
{
	bool ok;

	if (fConfigured) {
		return kIOReturnStillOpen;      /* (another size: another connection) */
	}
	if (!hevc_layout_of(&fLayout, c->width, c->height, c->bits) || c->frames == 0 || c->frames > HEVC_MOST_FRAMES || c->stream == 0 ||
	    c->stream > (32 << 20) || c->commands == 0 || c->commands > HEVC_MOST_COMMANDS) {
		return kIOReturnBadArgument;
	}
	if (!bringUp()) {
		return kIOReturnNotReady;
	}
	const uint32_t blocks = fLayout.width * fLayout.height, pu = hevc_room(blocks / 8 * 3), coefficients = hevc_room(blocks / 2 * 3);
	const uint64_t from = microseconds();

	fConfigured = true;
	if (gUsers++ == 0) {
		clockSet(true);
	}
	fCount = c->frames;
	fRoom = c->commands;
	ok = memoryNew(&fStream, c->stream) && memoryNew(&fWanted, fRoom * sizeof(struct tvpi_hevc_command)) &&
	    memoryNew(&fList, fRoom * sizeof(struct tvpi_hevc_command));
	if (ok && gPU.size < pu) {
		memoryFree(&gPU);
		ok = memoryNew(&gPU, pu);
	}
	if (ok && gCoefficients.size < coefficients) {
		memoryFree(&gCoefficients);
		ok = memoryNew(&gCoefficients, coefficients);
	}
	for (unsigned i = 0; ok && i < fCount; i++) {
		ok = memoryNew(&fFrames[i], fLayout.frame) && memoryNew(&fMotion[i], fLayout.motion);
	}
	c->rows = fLayout.rows;
	c->column = fLayout.column;
	c->frame = fLayout.frame;
	hakios_tl("hevc: %s: %ux%u, %u bits: %u frames of %u KB, %s%llu ms\n", fName, c->width, c->height, c->bits, fCount, fLayout.frame >> 10,
	    ok ? "in " : "NO MEMORY for them after ", (microseconds() - from) / 1000);
	if (!ok) {
		drop();
		return kIOReturnNoMemory;
	}
	return kIOReturnSuccess;
}

/* Both phases */
IOReturn
MiniHEVCUserClient::run(const struct hevc_run * job, struct tvpi_hevc_decode * d)
{
	struct hevc_run r = *job;
	uint64_t at = microseconds(), now;

	for (;;) {
		r.pu = gPU.physical;
		r.pu_bytes = (uint32_t) gPU.size;
		r.coeff = gCoefficients.physical;
		r.coeff_bytes = (uint32_t) gCoefficients.size;
		__builtin_arm_dsb(0xf);
		OSBitAndAtomic(~(INT_PHASE1 | INT_PHASE2), &gCame);     /* (nothing is running that could have something to say) */
		hevc_begin_phase1(&r, &writeRegister, NULL);
		if (!waitFor(INT_PHASE1)) {
			hakios_tl("hevc: phase 1 does not end (%u of %u commands, status %08x, interrupts %08x): no more pictures\n", rd(H_LIST_DONE),
			    rd(H_LIST_LENGTH), rd(H_STATUS), rd(HEVC_INT));
			gWorks = false;
			return kIOReturnTimeout;
		}
		d->done = rd(H_LIST_DONE);
		d->status = rd(H_STATUS);
		if (d->done == r.count) {
			break;
		}
		const uint32_t full = d->status & (H_STATUS_PU | H_STATUS_COEFF);
		HEVCMemory more = {};

		for (uint32_t bit = H_STATUS_COEFF; bit <= H_STATUS_PU; bit <<= 1) {
			HEVCMemory * const m = bit == H_STATUS_PU ? &gPU : &gCoefficients;

			if (!(full & bit)) {
				continue;
			}
			if (m->size >= kMostPhase1 || !memoryNew(&more, hevc_room((uint32_t) m->size + 1))) {
				hakios_tl("hevc: no more memory for phase 1 than %zu KB\n", m->size >> 10);
				return kIOReturnNoMemory;
			}
			memoryFree(m);
			*m = more;
			gStat.grown++;
			hakios_tl("hevc: phase 1 needs more memory for %s: %zu KB\n", bit == H_STATUS_PU ? "blocks" : "coefficients", m->size >> 10);
		}
		if (full == 0) {
			if (gStat.failed < 16) {
				hakios_tl("hevc: phase 1 stopped after %u of %u commands, status %08x: a stream that is damaged\n", d->done, r.count, d->status);
			}
			return kIOReturnIOError;
		}
	}
	now = microseconds();
	d->us[0] = (uint32_t) (now - at);
	at = now;
	hevc_begin_phase2(&r, &writeRegister, NULL);
	if (!waitFor(INT_PHASE2)) {
		hakios_tl("hevc: phase 2 does not end (interrupts %08x): no more pictures\n", rd(HEVC_INT));
		gWorks = false;
		return kIOReturnTimeout;
	}
	d->us[1] = (uint32_t) (microseconds() - at);
	return kIOReturnSuccess;
}

IOReturn
MiniHEVCUserClient::decode(struct tvpi_hevc_decode * d)
{
	struct hevc_run r;
	uint32_t where = 0;
	IOReturn ret;

	if (!fConfigured || !gWorks) {
		return kIOReturnNotReady;
	}
	if (!hevc_job_ok(d, &fLayout, fCount, (uint32_t) fStream.size, fRoom)) {
		return kIOReturnBadArgument;
	}
	if (!hevc_commands((struct tvpi_hevc_command *) fList.at, (const volatile struct tvpi_hevc_command *) fWanted.at, d->commands,
	    fStream.physical, d->stream, &where)) {
		hakios_tl("hevc: %s: command %u is not one a program may give\n", fName, where);
		return kIOReturnNotPermitted;
	}
	r.commands = fList.physical;
	r.count = d->commands;
	r.stream = fStream.physical;
	r.motion = d->motion ? fMotion[d->frame].physical : 0;
	r.collocated = d->collocated != HEVC_NONE ? fMotion[d->collocated].physical : 0;
	r.frame = fFrames[d->frame].physical;
	for (unsigned i = 0; i < 16; i++) {
		r.references[i] = fFrames[d->references[i]].physical;
	}
	r.config = d->config;
	r.poc = d->poc;
	r.layout = &fLayout;
	if (!(gBreak & 4)) {
		FlushPoC_DcacheRegion((vm_offset_t) fList.at, d->commands * sizeof(struct tvpi_hevc_command));
		FlushPoC_DcacheRegion((vm_offset_t) fStream.at, d->stream);
	}
	ret = run(&r, d);
	/* what the caches have of the frame is from before (they hold nothing written: programs only read it) */
	if (!(gBreak & 4)) {
		FlushPoC_DcacheRegion((vm_offset_t) fFrames[d->frame].at, fLayout.frame);
	}
	if ((gBreak & 1) && gStat.pictures % 10 == 9) {
		ret = kIOReturnIOError;
	}

	gStat.pictures++;
	gStat.failed += ret != kIOReturnSuccess;
	gStat.bytes += d->stream;
	gStat.commands += d->commands;
	for (unsigned i = 0; i < 2; i++) {
		gStat.us[i] += d->us[i];
		gStat.most[i] = MAX(gStat.most[i], d->us[i]);
	}
	const uint64_t now = microseconds();
	if (gStat.since == 0) {
		gStat.since = now;
	} else if (now - gStat.since > 10 * USEC_PER_SEC && gStat.pictures != 0) {
		const uint64_t n = gStat.pictures;

		hakios_tl("hevc: %llu pictures in %llu ms (%llu failed): phase 1 %llu us, at most %llu; phase 2 %llu us, at most %llu; %llu KB and %llu "
		    "commands each; %llu interrupts, %llu lost\n", n, (now - gStat.since) / 1000, gStat.failed, gStat.us[0] / n, gStat.most[0],
		    gStat.us[1] / n, gStat.most[1], gStat.bytes / n >> 10, gStat.commands / n, gStat.interrupts, gStat.polled);
		bzero(&gStat, sizeof(gStat));
		gStat.since = now;
	}
	return ret;
}

IOReturn
MiniHEVCUserClient::clientMemoryForType(UInt32 type, IOOptionBits * options, IOMemoryDescriptor ** memory)
{
	IOBufferMemoryDescriptor * m = NULL;

	IOLockLock(gLock);
	if (fConfigured && !fClosed) {
		m = type < fCount ? fFrames[type].memory : type == kHEVCStream ? fStream.memory : type == kHEVCCommands ? fWanted.memory : NULL;
	}
	if (m != NULL) {
		m->retain();
	}
	IOLockUnlock(gLock);
	if (m == NULL) {
		return kIOReturnBadArgument;
	}
	*options = type < HEVC_MOST_FRAMES ? kIOMapReadOnly : 0;
	*memory = m;
	return kIOReturnSuccess;
}

IOReturn
MiniHEVCUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments * args, IOExternalMethodDispatch *, OSObject *, void *)
{
	union {
		struct tvpi_hevc_about about;
		struct tvpi_hevc_configure configure;
		struct tvpi_hevc_decode decode;
	} r;
	const size_t size = selector == kHEVCAbout ? sizeof(r.about) : selector == kHEVCConfigure ? sizeof(r.configure) : sizeof(r.decode);
	IOReturn ret;

	if (selector > kHEVCDecode) {
		return kIOReturnUnsupported;
	}
	if (args->structureInput == NULL || args->structureInputSize != size || args->structureOutput == NULL || args->structureOutputSize < size) {
		return kIOReturnBadArgument;
	}
	bcopy(args->structureInput, &r, size);
	IOLockLock(gLock);
	if (fClosed) {
		ret = kIOReturnNotOpen;
	} else if (selector == kHEVCAbout) {
		r.about.version = 1;
		r.about.hz = gHz;
		ret = gTried && !gWorks ? kIOReturnNotReady : kIOReturnSuccess;
	} else {
		ret = selector == kHEVCConfigure ? configure(&r.configure) : decode(&r.decode);
	}
	IOLockUnlock(gLock);
	bcopy(&r, args->structureOutput, size);
	args->structureOutputSize = (uint32_t) size;
	return ret;
}

IOReturn
MiniHEVCUserClient::clientClose(void)
{
	IOLockLock(gLock);              /* (a picture being decoded is waited for) */
	fClosed = true;
	drop();
	IOLockUnlock(gLock);
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

void
MiniHEVCUserClient::free(void)
{
	IOLockLock(gLock);
	drop();
	IOLockUnlock(gLock);
	IOUserClient::free();
}

void
MiniHEVCStart(void)
{
	uint32_t on = 1;
	IOService * provider = IOService::getPlatform();

	if (PE_parse_boot_argn("hevc", &on, sizeof(on)) && on == 0) {
		hakios_tl("hevc: off (boot-arg hevc=0)\n");
		return;
	}
	(void) PE_parse_boot_argn("hevc_break", &gBreak, sizeof(gBreak));
	gLock = IOLockAlloc();
	gLine = IOSimpleLockAlloc();
	MiniHEVC * service = OSTypeAlloc(MiniHEVC);
	if (gLock == NULL || gLine == NULL || service == NULL || provider == NULL || !service->init() || !service->attach(provider) || !service->start(provider)) {
		hakios_tl("hevc: cannot create the service\n");
	}
	OSSafeReleaseNULL(service);
}

#else /* !ARM64_BOARD_CONFIG_BCM2711 */

void
MiniHEVCStart(void)
{
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
