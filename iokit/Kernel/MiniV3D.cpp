/*
 * MiniV3D: the Raspberry Pi 4's GPU, a Broadcom V3D 4.2 ("VideoCore VI"), after Linux's drivers/gpu/drm/v3d
 * and drivers/pmdomain/bcm/bcm2835-power.c.
 *
 * So far the first steps of a driver, run once some seconds after boot and reported on the console ("v3d:" lines,
 * one before each step, so that a step the hardware stops at is the last line):
 *
 *   1. power: the V3D's clock, its reset line in the power manager, the two bridges between it and the system bus
 *   2. the ident registers of the hub and of core 0
 *   3. the MMU: one table of 4 KiB pages for the V3D's whole 4 GiB of addresses; the V3D reads and writes memory
 *      through it and nothing else
 *   4. two jobs for the TFU (the texture formatting unit): an image in rows copied into UIF, the tiled layout that
 *      textures and render targets have, and every pixel looked for where Mesa's layout code says it is
 *
 * The memory the V3D shares with the CPU is flushed from the CPU's caches around each job: the A72's caches are
 * not seen by the V3D (and QEMU has none, so only the Pi shows a missing flush).
 *
 * QEMU has no V3D but the model of patches/qemu-pi4-v3d.patch, which knows exactly these steps.
 * boot-arg v3d=0: leave the V3D alone. v3d_wait=N: start N seconds after IOKit (20). v3d_break=1 or 2: do one step
 * wrong on purpose (the bridges not started; the TFU's destination read-only), for scripts/test-v3d.sh to see that a
 * failure is reported as one.
 */

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <pexpert/pexpert.h>
#include <pexpert/arm64/board_config.h>
#include "MiniDrivers.h"

#if defined(ARM64_BOARD_CONFIG_BCM2711)

extern "C" {
vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);
/* bsd/dev/arm/bcm_usb_root.h: a firmware property call, words[0] its size in bytes */
bool bcm2711_fw_property(uint32_t * words, unsigned count);
void hakios_tl(const char * format, ...) __printflike(1, 2);
}

/* Where the BCM2711 has them (Linux's bcm2711.dtsi; bus 0x7exxxxxx is CPU 0xfexxxxxx). */
#define PM_PHYS                 0xfe100000ULL   /* power manager, then the clock manager at +0x1000 */
#define V3D_PHYS                0xfec00000ULL   /* hub, core 0 at +0x4000, the bus bridge at +0x11000 */

#define PM_PASSWORD             0x5a000000U
#define PM_GRAFX                0x10c
#define PM_V3DRSTN              (1U << 6)       /* 1: the V3D is out of reset */
#define CM_V3DCTL               0x038
#define CM_V3DDIV               0x03c
#define CM_ENABLE               (1U << 4)
#define CM_GATE                 (1U << 6)
#define CM_BUSY                 (1U << 7)
#define ASB_V3D_S_CTRL          0x08
#define ASB_V3D_M_CTRL          0x0c
#define ASB_REQ_STOP            (1U << 0)
#define ASB_ACK                 (1U << 1)
#define ASB_AXI_BRDG_ID         0x20

#define HUB_IDENT0              0x0008
#define HUB_IDENT1              0x000c
#define HUB_IDENT1_WITH_TFU     (1U << 17)
#define HUB_IDENT2              0x0010
#define HUB_IDENT2_WITH_MMU     (1U << 8)
#define HUB_IDENT3              0x0014
#define HUB_INT_STS             0x0050
#define HUB_INT_CLR             0x0058
#define HUB_INT_MSK_STS         0x005c
#define HUB_INT_MSK_SET         0x0060
#define HUB_INT_MSK_CLR         0x0064
#define HUB_INT_TFUF            (1U << 0)
#define HUB_INT_TFUC            (1U << 1)       /* a TFU job is complete */
#define HUB_INT_MMU_CAP         (1U << 3)
#define HUB_INT_MMU_PTI         (1U << 4)       /* the V3D used an address without a page */
#define HUB_INT_MMU_WRV         (1U << 5)       /* the V3D wrote to a read-only page */
#define HUB_INTS                (HUB_INT_TFUF | HUB_INT_TFUC | HUB_INT_MMU_CAP | HUB_INT_MMU_PTI | HUB_INT_MMU_WRV)
#define TFU_CS                  0x0400
#define TFU_CS_BUSY             (1U << 0)
#define TFU_ICFG                0x0408
#define TFU_ICFG_IOC            (1U << 0)       /* interrupt on completion; writing ICFG starts the job */
#define TFU_ICFG_TTYPE_SHIFT    9
#define TFU_ICFG_FORMAT_SHIFT   18
#define TFU_ICFG_FORMAT_RASTER  0
#define TFU_ICFG_OPAD_SHIFT     22
#define TFU_IIA                 0x040c
#define TFU_ICA                 0x0410
#define TFU_IIS                 0x0414
#define TFU_IUA                 0x0418
#define TFU_IOA                 0x041c
#define TFU_IOA_FORMAT_SHIFT    3
#define TFU_IOA_FORMAT_UIF_NO_XOR 6
#define TFU_IOA_FORMAT_UIF_XOR  7
#define TFU_IOS                 0x0420
#define TFU_COEF0               0x0424
#define MMUC_CONTROL            0x1000
#define MMUC_CONTROL_ENABLE     (1U << 0)
#define MMUC_CONTROL_FLUSH      (1U << 1)
#define MMUC_CONTROL_FLUSHING   (1U << 2)
#define MMU_CTL                 0x1200
#define MMU_CTL_ENABLE          (1U << 0)
#define MMU_CTL_TLB_CLEAR       (1U << 2)
#define MMU_CTL_TLB_CLEARING    (1U << 7)
#define MMU_CTL_ON              (MMU_CTL_ENABLE | (1U << 16) | (1U << 19) | (1U << 18) | (1U << 11) | (1U << 10) | (1U << 26) | (1U << 25))
#define MMU_PT_PA_BASE          0x1204
#define MMU_VIO_ID              0x122c
#define MMU_ILLEGAL_ADDR        0x1230
#define MMU_ILLEGAL_ADDR_ENABLE (1U << 31)
#define MMU_VIO_ADDR            0x1234
#define MMU_DEBUG_INFO          0x1238

#define CORE_IDENT0             0x0000
#define CORE_IDENT1             0x0004
#define CORE_IDENT2             0x0008
#define CORE_L2TFLSTA           0x0034
#define CORE_L2TFLEND           0x0038
#define CORE_INT_CLR            0x0058
#define CORE_INT_MSK_SET        0x0060
#define CORE_ERR_STAT           0x0f20

#define V3D_PAGE                4096U
#define V3D_PT_ENTRIES          (1U << 20)      /* 4 GiB of V3D addresses */
#define PTE_VALID               (1U << 28)
#define PTE_WRITEABLE           (1U << 29)
#define TEXTURE_RGBA8           4

static vm_offset_t gPM, gCM, gHub, gCore, gASB;
static uint32_t gBreak;
static IOBufferMemoryDescriptor * gPTMemory, * gScratchMemory;
static uint32_t * gPT;

static inline uint32_t
rd(vm_offset_t base, uint32_t reg)
{
	uint32_t v = *(volatile uint32_t *)(base + reg);
	__asm__ volatile ("dmb sy" ::: "memory");
	return v;
}

static inline void
wr(vm_offset_t base, uint32_t reg, uint32_t v)
{
	*(volatile uint32_t *)(base + reg) = v;
	__asm__ volatile ("dsb sy" ::: "memory");
}

static uint64_t
microseconds(void)
{
	uint64_t ns;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000;
}

/* Until the masked bits of a register are as wanted, or for so many milliseconds. */
static bool
waitFor(vm_offset_t base, uint32_t reg, uint32_t mask, uint32_t want, unsigned ms)
{
	uint64_t end = microseconds() + (uint64_t) ms * 1000;
	for (;;) {
		if ((rd(base, reg) & mask) == want) {
			return true;
		}
		if (microseconds() > end) {
			return (rd(base, reg) & mask) == want;
		}
		IODelay(2);
	}
}

/* A firmware clock tag with three words of value: the clock, then what the tag reads or sets. */
static bool
fwClock(uint32_t tag, uint32_t clock, uint32_t * value)
{
	uint32_t m[9] = { sizeof(m), 0, tag, 12, 0, clock, *value, 0, 0 };
	if (!bcm2711_fw_property(m, 9) || !(m[4] & 0x80000000U)) {
		return false;
	}
	*value = m[6];
	return true;
}

static bool
bridge(uint32_t reg, const char * name)
{
	wr(gASB, reg, PM_PASSWORD | (rd(gASB, reg) & ~ASB_REQ_STOP));
	if (!waitFor(gASB, reg, ASB_ACK, 0, 10)) {
		hakios_tl("v3d: the %s bridge does not start (%x)\n", name, rd(gASB, reg));
		return false;
	}
	return true;
}

/* Linux's bcm2835_asb_power_on() for the V3D, with the clock the firmware runs it at. */
static bool
powerOn(void)
{
	enum { kClockV3D = 5 };
	uint32_t state = 0, rate = 0, max = 0;
	bool haveState = fwClock(0x00030001, kClockV3D, &state);
	bool haveRate = fwClock(0x00030002, kClockV3D, &rate);
	bool haveMax = fwClock(0x00030004, kClockV3D, &max);
	hakios_tl("v3d: the firmware's V3D clock: state %x%s, %u Hz%s, at most %u Hz%s\n", state, haveState ? "" : " (no answer)",
	    rate, haveRate ? "" : " (no answer)", max, haveMax ? "" : " (no answer)");

	gPM = ml_io_map(PM_PHYS, 0x2000);
	vm_offset_t v3d = ml_io_map(V3D_PHYS, 0x12000);
	if (gPM == 0 || v3d == 0) {
		hakios_tl("v3d: cannot map the registers\n");
		return false;
	}
	gCM = gPM + 0x1000;
	gHub = v3d;
	gCore = v3d + 0x4000;
	gASB = v3d + 0x11000;
	hakios_tl("v3d: before: PM_GRAFX %08x, CM_V3DCTL %08x, CM_V3DDIV %08x\n", rd(gPM, PM_GRAFX), rd(gCM, CM_V3DCTL),
	    rd(gCM, CM_V3DDIV));

	if (haveMax && max != 0) {
		uint32_t on = 1, set = max;
		bool stateSet = fwClock(0x00038001, kClockV3D, &on);
		bool rateSet = fwClock(0x00038002, kClockV3D, &set);
		hakios_tl("v3d: asked the firmware for the clock on%s (state %x) at %u Hz%s (now %u Hz): CM_V3DCTL %08x, CM_V3DDIV %08x\n",
		    stateSet ? "" : ": no answer", on, max, rateSet ? "" : ": no answer", set, rd(gCM, CM_V3DCTL), rd(gCM, CM_V3DDIV));
	}

	hakios_tl("v3d: reading the bridge\n");
	uint32_t id = rd(gASB, ASB_AXI_BRDG_ID), master = rd(gASB, ASB_V3D_M_CTRL), slave = rd(gASB, ASB_V3D_S_CTRL);
	hakios_tl("v3d: bridge id %08x (\"BRDG\" is 62726467), master %x, slave %x\n", id, master, slave);

	if ((rd(gPM, PM_GRAFX) & PM_V3DRSTN) && !(master & (ASB_REQ_STOP | ASB_ACK)) && !(slave & (ASB_REQ_STOP | ASB_ACK)) &&
	    (rd(gCM, CM_V3DCTL) & CM_ENABLE)) {
		hakios_tl("v3d: already out of reset, with its clock and its bridges\n");
		return true;
	}
	/* The clock for a moment, for the reset to go through the V3D; then out of reset, the clock, the bridges. */
	wr(gCM, CM_V3DCTL, PM_PASSWORD | rd(gCM, CM_V3DCTL) | CM_ENABLE | CM_GATE);
	IODelay(10);
	wr(gCM, CM_V3DCTL, PM_PASSWORD | (rd(gCM, CM_V3DCTL) & ~CM_ENABLE));
	if (!waitFor(gCM, CM_V3DCTL, CM_BUSY, 0, 10)) {
		hakios_tl("v3d: the clock does not stop (CM_V3DCTL %08x)\n", rd(gCM, CM_V3DCTL));
	}
	wr(gPM, PM_GRAFX, PM_PASSWORD | rd(gPM, PM_GRAFX) | PM_V3DRSTN);
	wr(gCM, CM_V3DCTL, PM_PASSWORD | rd(gCM, CM_V3DCTL) | CM_ENABLE | CM_GATE);
	IODelay(10);
	hakios_tl("v3d: out of reset: PM_GRAFX %08x, CM_V3DCTL %08x, CM_V3DDIV %08x\n", rd(gPM, PM_GRAFX), rd(gCM, CM_V3DCTL),
	    rd(gCM, CM_V3DDIV));
	if (!(rd(gPM, PM_GRAFX) & PM_V3DRSTN)) {
		hakios_tl("v3d: PM_GRAFX did not take the reset bit\n");
		return false;
	}
	if (gBreak != 1 && (!bridge(ASB_V3D_M_CTRL, "master") || !bridge(ASB_V3D_S_CTRL, "slave"))) {
		return false;
	}
	hakios_tl("v3d: bridges on: master %x, slave %x\n", rd(gASB, ASB_V3D_M_CTRL), rd(gASB, ASB_V3D_S_CTRL));
	return true;
}

static bool
ident(void)
{
	hakios_tl("v3d: reading the hub\n");
	uint32_t hub0 = rd(gHub, HUB_IDENT0), hub1 = rd(gHub, HUB_IDENT1), hub2 = rd(gHub, HUB_IDENT2), hub3 = rd(gHub, HUB_IDENT3);
	unsigned version = (hub1 & 15) * 10 + ((hub1 >> 4) & 15);
	hakios_tl("v3d: hub ident %08x %08x %08x %08x: V3D %u.%u.%u, %u core(s), TFU %s, MMU %s\n", hub0, hub1, hub2, hub3,
	    version / 10, version % 10, (hub3 >> 8) & 255, (hub1 >> 8) & 15, (hub1 & HUB_IDENT1_WITH_TFU) ? "yes" : "no",
	    (hub2 & HUB_IDENT2_WITH_MMU) ? "yes" : "no");
	if (version != 42 || !(hub1 & HUB_IDENT1_WITH_TFU) || !(hub2 & HUB_IDENT2_WITH_MMU) || ((hub1 >> 8) & 15) != 1) {
		hakios_tl("v3d: not the V3D 4.2 with one core, a TFU and an MMU that this driver knows\n");
		return false;
	}
	hakios_tl("v3d: reading core 0\n");
	uint32_t core0 = rd(gCore, CORE_IDENT0), core1 = rd(gCore, CORE_IDENT1), core2 = rd(gCore, CORE_IDENT2);
	uint32_t debug = rd(gHub, MMU_DEBUG_INFO);
	hakios_tl("v3d: core ident %08x %08x %08x (\"V3D\" %s), error status %x; MMU: %u-bit physical, %u-bit V3D addresses (%x)\n",
	    core0, core1, core2, (core0 & 0xffffff) == 0x443356 ? "yes" : "NO", rd(gCore, CORE_ERR_STAT), 30 + ((debug >> 8) & 15),
	    30 + ((debug >> 4) & 15), debug);
	if ((core0 & 0xffffff) != 0x443356) {
		return false;
	}
	/*
	 * A flush of the texture cache is always of all of it. The hub's interrupts are unmasked as Linux has them (a
	 * masked one may not show in the status register); the jobs here are polled, and the interrupt controller does
	 * not pass the V3D's line (SPI 74) on, which nothing has asked it for.
	 */
	wr(gCore, CORE_L2TFLSTA, 0);
	wr(gCore, CORE_L2TFLEND, ~0U);
	wr(gCore, CORE_INT_MSK_SET, ~0U);
	wr(gCore, CORE_INT_CLR, ~0U);
	wr(gHub, HUB_INT_CLR, HUB_INTS);
	wr(gHub, HUB_INT_MSK_SET, ~HUB_INTS);
	wr(gHub, HUB_INT_MSK_CLR, HUB_INTS);
	hakios_tl("v3d: hub interrupts: status %x, masked %x\n", rd(gHub, HUB_INT_STS), rd(gHub, HUB_INT_MSK_STS));
	return true;
}

static IOBufferMemoryDescriptor *
memoryInOnePiece(size_t size)
{
	IOBufferMemoryDescriptor * memory = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(kernel_task,
	    kIODirectionInOut | kIOMemoryPhysicallyContiguous | kIOMapWriteCombineCache, size, 0x00000000fffff000ULL);
	if (memory != NULL) {
		bzero(memory->getBytesNoCopy(), size);
		FlushPoC_DcacheRegion((vm_offset_t) memory->getBytesNoCopy(), size);
	}
	return memory;
}

/* Pages anywhere, as a buffer of Mesa's will be: mapped for the V3D page by page, and cached for the CPU. */
static IOBufferMemoryDescriptor *
memoryInPages(size_t size)
{
	IOBufferMemoryDescriptor * memory = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionInOut, size, page_size);
	if (memory != NULL && memory->prepare() != kIOReturnSuccess) {
		OSSafeReleaseNULL(memory);
	}
	return memory;
}

static bool
mmuFlush(void)
{
	bool idle = waitFor(gHub, MMU_CTL, MMU_CTL_TLB_CLEARING, 0, 100);
	wr(gHub, MMU_CTL, rd(gHub, MMU_CTL) | MMU_CTL_TLB_CLEAR);
	wr(gHub, MMUC_CONTROL, MMUC_CONTROL_FLUSH | MMUC_CONTROL_ENABLE);
	bool cleared = waitFor(gHub, MMU_CTL, MMU_CTL_TLB_CLEARING, 0, 100);
	bool flushed = waitFor(gHub, MMUC_CONTROL, MMUC_CONTROL_FLUSHING, 0, 100);
	if (!idle || !cleared || !flushed) {
		hakios_tl("v3d: MMU flush: %s%s%s(MMU_CTL %08x, MMUC_CONTROL %08x)\n", idle ? "" : "busy before, ",
		    cleared ? "" : "TLB not cleared, ", flushed ? "" : "cache not flushed, ", rd(gHub, MMU_CTL), rd(gHub, MMUC_CONTROL));
	}
	return cleared && flushed;
}

static bool
mmuOn(void)
{
	gPTMemory = memoryInOnePiece(V3D_PT_ENTRIES * sizeof(uint32_t));
	gScratchMemory = memoryInOnePiece(page_size);
	if (gPTMemory == NULL || gScratchMemory == NULL) {
		hakios_tl("v3d: no memory in one piece for the page table (%p) or the scratch page (%p)\n", gPTMemory, gScratchMemory);
		return false;
	}
	gPT = (uint32_t *) gPTMemory->getBytesNoCopy();
	addr64_t table = gPTMemory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone);
	addr64_t scratch = gScratchMemory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone);
	hakios_tl("v3d: page table at %#llx, scratch page at %#llx; turning the MMU on\n", table, scratch);
	wr(gHub, MMU_PT_PA_BASE, (uint32_t) (table >> 12));
	wr(gHub, MMU_CTL, MMU_CTL_ON);
	wr(gHub, MMU_ILLEGAL_ADDR, (uint32_t) (scratch >> 12) | MMU_ILLEGAL_ADDR_ENABLE);
	wr(gHub, MMUC_CONTROL, MMUC_CONTROL_ENABLE);
	bool ok = mmuFlush();
	hakios_tl("v3d: MMU %s: MMU_CTL %08x, table register %08x, MMUC_CONTROL %08x\n", ok ? "on" : "NOT on", rd(gHub, MMU_CTL),
	    rd(gHub, MMU_PT_PA_BASE), rd(gHub, MMUC_CONTROL));
	return ok;
}

/* Memory at a V3D address (a multiple of 4096), or taken out again. */
static void
mmuMap(uint32_t address, IOBufferMemoryDescriptor * memory, bool writable, bool mapped)
{
	IOByteCount length = memory->getLength();
	for (IOByteCount offset = 0; offset < length; offset += V3D_PAGE) {
		addr64_t physical = memory->getPhysicalSegment(offset, NULL, kIOMemoryMapperNone);
		bool fits = physical != 0 && (physical >> 12) < (1U << 24);     /* an entry holds 24 bits of page number */
		gPT[(address + offset) >> 12] = !mapped || !fits ? 0 : PTE_VALID | (writable ? PTE_WRITEABLE : 0) | (uint32_t) (physical >> 12);
	}
	FlushPoC_DcacheRegion((vm_offset_t) &gPT[address >> 12], (length >> 12) * sizeof(uint32_t));
	__asm__ volatile ("dsb sy" ::: "memory");
	(void) mmuFlush();
}

/* Mesa's v3d_get_ub_pad(): the rows of 8x8-pixel blocks the hardware wants below an image of this height. */
static uint32_t
uifPadding(uint32_t height)
{
	uint32_t rows = ((height + 7) & ~7U) / 8, inCache = rows % 32;
	if (inCache == 0) {
		return 0;
	}
	if (inCache < 12) {
		return rows < 32 ? 0 : 12 - inCache;
	}
	return inCache > 20 ? 32 - inCache : 0;
}

/* Mesa's v3d_get_uif_pixel_offset() for 4-byte pixels: 4x4-pixel utiles, 2x2 of them a block, columns 4 blocks wide. */
static uint32_t
uifOffset(uint32_t paddedHeight, uint32_t x, uint32_t y, bool exclusiveOr)
{
	uint32_t blockX = x / 8, blockY = y / 8;
	if (exclusiveOr && ((blockX / 4) & 1)) {
		blockY ^= 16;
	}
	return 256 * ((blockX / 4) * (paddedHeight / 8) * 4 + (blockX & 3) + blockY * 4) +
	       ((x & 4) ? 64 : 0) + ((y & 4) ? 128 : 0) + (x & 3) * 4 + (y & 3) * 16;
}

static inline uint32_t
pixelAt(uint32_t x, uint32_t y)
{
	return 0xc3000000U | (y << 12) | x;
}

/* A width x height image in rows, through the TFU into UIF, and back out pixel by pixel. */
static bool
tfuCopy(uint32_t width, uint32_t height)
{
	uint32_t padded = ((height + 7) & ~7U) + uifPadding(height) * 8, alignedWidth = (width + 31) & ~31U;
	bool exclusiveOr = (padded / 8) % 32 == 0;
	size_t sourceSize = round_page((size_t) width * height * 4), guard = page_size;
	size_t imageSize = round_page((size_t) alignedWidth * padded * 4);
	const uint32_t sourceAt = 0x00100000, destinationAt = 0x04000000;
	bool ok = false;

	IOBufferMemoryDescriptor * source = memoryInPages(sourceSize);
	IOBufferMemoryDescriptor * destination = memoryInPages(imageSize + guard);
	if (source == NULL || destination == NULL) {
		hakios_tl("v3d: TFU %ux%u: no memory (%zu and %zu KB)\n", width, height, sourceSize >> 10, (imageSize + guard) >> 10);
		if (source != NULL) {
			source->complete();
		}
		if (destination != NULL) {
			destination->complete();
		}
		OSSafeReleaseNULL(source);
		OSSafeReleaseNULL(destination);
		return false;
	}
	uint32_t * from = (uint32_t *) source->getBytesNoCopy(), * to = (uint32_t *) destination->getBytesNoCopy();
	for (uint32_t y = 0; y < height; y++) {
		for (uint32_t x = 0; x < width; x++) {
			from[y * width + x] = pixelAt(x, y);
		}
	}
	for (size_t i = 0; i < (imageSize + guard) / 4; i++) {
		to[i] = 0xdeadbeefU;
	}
	FlushPoC_DcacheRegion((vm_offset_t) from, sourceSize);
	FlushPoC_DcacheRegion((vm_offset_t) to, imageSize + guard);
	mmuMap(sourceAt, source, false, true);
	mmuMap(destinationAt, destination, gBreak != 2, true);

	hakios_tl("v3d: TFU %ux%u: rows at V3D %#x (pages from %#llx) into UIF%s at %#x (pages from %#llx), %u rows with padding; TFU_CS %08x\n",
	    width, height, sourceAt, source->getPhysicalSegment(0, NULL, kIOMemoryMapperNone), exclusiveOr ? " XOR" : "", destinationAt,
	    destination->getPhysicalSegment(0, NULL, kIOMemoryMapperNone), padded, rd(gHub, TFU_CS));
	wr(gHub, HUB_INT_CLR, HUB_INTS);
	wr(gHub, TFU_IIA, sourceAt);
	wr(gHub, TFU_IIS, width);                       /* the rows' stride, in pixels */
	wr(gHub, TFU_ICA, 0);
	wr(gHub, TFU_IUA, 0);
	wr(gHub, TFU_IOA, destinationAt | ((exclusiveOr ? TFU_IOA_FORMAT_UIF_XOR : TFU_IOA_FORMAT_UIF_NO_XOR) << TFU_IOA_FORMAT_SHIFT));
	wr(gHub, TFU_IOS, (height << 16) | width);
	wr(gHub, TFU_COEF0, 0);
	uint64_t start = microseconds();
	wr(gHub, TFU_ICFG, (TFU_ICFG_FORMAT_RASTER << TFU_ICFG_FORMAT_SHIFT) | (TEXTURE_RGBA8 << TFU_ICFG_TTYPE_SHIFT) |
	    (uifPadding(height) << TFU_ICFG_OPAD_SHIFT) | TFU_ICFG_IOC);
	bool done = waitFor(gHub, HUB_INT_STS, HUB_INT_TFUC, HUB_INT_TFUC, 1000);
	uint64_t took = microseconds() - start;
	uint32_t status = rd(gHub, HUB_INT_STS);
	hakios_tl("v3d: TFU %ux%u: %s after %llu us; interrupt status %x, TFU_CS %08x, MMU_CTL %08x, violation at %x (id %x), core errors %x\n",
	    width, height, done ? "complete" : "NOT complete", took, status, rd(gHub, TFU_CS), rd(gHub, MMU_CTL), rd(gHub, MMU_VIO_ADDR),
	    rd(gHub, MMU_VIO_ID), rd(gCore, CORE_ERR_STAT));
	wr(gHub, HUB_INT_CLR, HUB_INTS);

	/* What the V3D wrote is in memory, not in the CPU's caches. */
	FlushPoC_DcacheRegion((vm_offset_t) to, imageSize + guard);
	uint32_t right = 0, wrong = 0, untouched = 0, firstX = 0, firstY = 0, firstValue = 0;
	for (uint32_t y = 0; y < height; y++) {
		for (uint32_t x = 0; x < width; x++) {
			uint32_t value = to[uifOffset(padded, x, y, exclusiveOr) / 4];
			if (value == pixelAt(x, y)) {
				right++;
			} else {
				if (wrong++ == 0) {
					firstX = x;
					firstY = y;
					firstValue = value;
				}
				untouched += value == 0xdeadbeefU;
			}
		}
	}
	bool guarded = true;
	for (size_t i = imageSize / 4; i < (imageSize + guard) / 4; i++) {
		guarded = guarded && to[i] == 0xdeadbeefU;
	}
	ok = done && wrong == 0 && guarded && !(status & (HUB_INT_MMU_CAP | HUB_INT_MMU_PTI | HUB_INT_MMU_WRV | HUB_INT_TFUF));
	hakios_tl("v3d: TFU %ux%u: %u of %u pixels where UIF has them%s; %s\n", width, height, right, width * height,
	    guarded ? "" : "; WROTE PAST THE IMAGE", ok ? "ok" : "FAILED");
	if (wrong != 0) {
		hakios_tl("v3d: TFU %ux%u: %u wrong (%u never written), the first at %u,%u: %08x for %08x; the image starts %08x %08x %08x %08x, "
		    "word 16 %08x, 64 %08x, 256 %08x\n", width, height, wrong, untouched, firstX, firstY, firstValue, pixelAt(firstX, firstY),
		    to[0], to[1], to[2], to[3], to[16], to[64], to[256]);
	}
	if (ok && took != 0) {
		hakios_tl("v3d: TFU %ux%u: %llu megapixels a second\n", width, height, (uint64_t) width * height / took);
	}
	mmuMap(sourceAt, source, false, false);
	mmuMap(destinationAt, destination, true, false);
	source->complete();
	destination->complete();
	source->release();
	destination->release();
	return ok;
}

static void
bringUp(void *, wait_result_t)
{
	uint32_t wait = 20;
	(void) PE_parse_boot_argn("v3d_wait", &wait, sizeof(wait));
	(void) PE_parse_boot_argn("v3d_break", &gBreak, sizeof(gBreak));
	IOSleep(wait * 1000);
	hakios_tl("v3d: starting the Pi 4's GPU\n");
	bool ok = powerOn() && ident() && mmuOn();
	if (ok) {
		bool small = tfuCopy(64, 64);
		bool screen = tfuCopy(1920, 1080);
		ok = small && screen;
	}
	if (gHub != 0 && gBreak != 1) {
		wr(gHub, HUB_INT_MSK_SET, ~0U);
		wr(gHub, HUB_INT_CLR, HUB_INTS);
	}
	hakios_tl("v3d: %s\n", ok ? "PASS: power, ident, MMU and TFU jobs work" : "FAIL (see the lines above)");
	thread_terminate(current_thread());
}

void
MiniV3DStart(void)
{
	uint32_t on = 1;
	thread_t thread;
	if (PE_parse_boot_argn("v3d", &on, sizeof(on)) && on == 0) {
		hakios_tl("v3d: off (boot-arg v3d=0)\n");
		return;
	}
	if (kernel_thread_start(&bringUp, NULL, &thread) != KERN_SUCCESS) {
		hakios_tl("v3d: no thread\n");
		return;
	}
	thread_set_thread_name(thread, "V3D");
	thread_deallocate(thread);
}

#else /* !ARM64_BOARD_CONFIG_BCM2711 */

void
MiniV3DStart(void)
{
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
