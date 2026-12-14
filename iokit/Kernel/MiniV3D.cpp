/*
 * MiniV3D: the Raspberry Pi 4's GPU, a Broadcom V3D 4.2 ("VideoCore VI"), after Linux's drivers/gpu/drm/v3d
 * and drivers/pmdomain/bcm/bcm2835-power.c. It offers what Linux's driver offers (include/uapi/drm/v3d_drm.h), for
 * Mesa's v3d to be the OpenGL ES of this system: buffers the V3D and a program share, and jobs for the V3D that
 * name them. A request's number is the selector of the user client's call, and its structure the call's.
 *
 *   power    the V3D's clock, its reset line in the power manager, the two bridges between it and the system bus
 *   MMU      one table of 4 KiB pages for the V3D's whole 4 GiB of addresses; the V3D reads and writes memory through
 *            it and nothing else. Every program's buffers are in the one table (as with Linux)
 *   buffers  pages from anywhere, wired, with an address of the V3D's for as long as they exist. A program maps one as
 *            the client memory of the type that is its handle. They are not cached by the CPU (write-combined, as
 *            Linux has them): the A72's caches are not seen by the V3D
 *   jobs     one queue for all programs, run in the order they came by one thread: a job of control lists (the binner
 *            first, if it has a list for it, then the renderer), or a job for the TFU, the texture formatting unit.
 *            A job has a number; it is done when the count of jobs done has reached it
 *   syncobj  the number of the job that named it as its out_sync, to wait for
 *   done     (not Linux's) the count of jobs done, in a page a program maps read-only as the client memory of type
 *            TVPI_V3D_DONE_PAGE; and a job's number, in the low 32 bits, in the request that made it (SUBMIT_CL's
 *            pad, SUBMIT_TFU's v71.pad). A program that remembers which job last named each of its buffers knows,
 *            without a call, that a buffer is idle: Mesa asks that of a buffer before it maps one, and before it
 *            takes one from its cache, more than a thousand times a second
 *   surfaces an IOSurface's pixels as a buffer (not Linux's: selector 0xe2, where Linux has a dma-buf): the same pages,
 *            for the V3D to draw a frame into the memory the display shows. Those pages are cached by the CPU; what
 *            it holds of them is written back and forgotten when the buffer is made, and whoever reads the pixels
 *            after the V3D drew into them waits for the job and forgets them again (MiniIOSurface's lock, the display)
 *
 * The thread hears of a job's end by the V3D's interrupt (SPI 74), and looks at the status registers every
 * millisecond whether one came or not. A job that makes no progress for half a second is given up, and the V3D reset.
 *
 * Started some seconds after boot and reported on the console ("v3d:" lines, one before each step, so that a step
 * the hardware stops at is the last line): power, the ident registers, the MMU, the interrupt, and two jobs for the
 * TFU through the queue (an image in rows copied into UIF, the tiled layout that textures and render targets have, and
 * every pixel looked for where Mesa's layout code says it is). The service is there for programs if all of it worked.
 *
 * QEMU has no V3D but the model of patches/qemu-pi4-v3d.patch, which knows these steps and ends control lists
 * without drawing. boot-arg v3d=0: leave the V3D alone. v3d_wait=N: start N seconds after IOKit (20). v3d_irq=0: no
 * interrupt. v3d_poll_us=N (or v3d_poll_ms=N): the status registers read every N us instead of every 250. v3d_break=1 or 2: do one step wrong on purpose (the bridges not started; the TFU's destination
 * read-only), for scripts/test-v3d.sh to see that a failure is reported as one.
 */

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOService.h>
#include <IOKit/IOSubMemoryDescriptor.h>
#include <IOKit/IOUserClient.h>
#include <kern/clock.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <libkern/copyio.h>
#include <pexpert/pexpert.h>
#include <pexpert/arm64/board_config.h>
#include <sys/param.h>
#include "MiniDrivers.h"

extern "C" uint64_t get_task_uniqueid(task_t task);
#include "MiniIOSurface.h"

#if defined(ARM64_BOARD_CONFIG_BCM2711)

#include "arm/BCM2711InterruptController.h"

extern "C" {
vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);
/* bsd/dev/arm/bcm_usb_root.h: a firmware property call, words[0] its size in bytes */
bool bcm2711_fw_property(uint32_t * words, unsigned count);
void hakios_tl(const char * format, ...) __printflike(1, 2);
void hakios_display_poll_settle(void);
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

#define HUB_UIFCFG              0x0004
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
#define TFU_COEF0_USECOEF       (1U << 31)
#define TFU_COEF1               0x0428
#define TFU_COEF2               0x042c
#define TFU_COEF3               0x0430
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
#define CORE_SLCACTL            0x0024
#define CORE_L2TCACTL           0x0030
#define CORE_L2TCACTL_L2TFLS    (1U << 0)       /* flush the texture cache; set until it is done */
#define CORE_L2TCACTL_FLM_FLUSH (0U << 1)
#define CORE_L2TCACTL_FLM_CLEAN (2U << 1)
#define CORE_L2TCACTL_TMUWCF    (1U << 8)       /* write out what the texture units have written */
#define CORE_L2TFLSTA           0x0034
#define CORE_L2TFLEND           0x0038
#define CORE_INT_STS            0x0050
#define CORE_INT_CLR            0x0058
#define CORE_INT_MSK_STS        0x005c
#define CORE_INT_MSK_SET        0x0060
#define CORE_INT_MSK_CLR        0x0064
#define CORE_INT_FRDONE         (1U << 0)       /* the renderer is at the end of its list */
#define CORE_INT_FLDONE         (1U << 1)       /* the binner is */
#define CORE_INT_OUTOMEM        (1U << 2)       /* the binner wants more memory */
#define CORE_INT_GMPV           (1U << 5)
#define CORE_INTS               (CORE_INT_FRDONE | CORE_INT_FLDONE | CORE_INT_OUTOMEM | CORE_INT_GMPV)
#define CLE_CT0CA               0x0110          /* where the binner (0) and the renderer (1) are in their lists */
#define CLE_CT0RA               0x0118
#define CLE_CT0QTS              0x015c
#define CLE_CT0QTS_ENABLE       (1U << 1)
#define CLE_CT0QBA              0x0160          /* a list's start, then its end: writing the end starts it */
#define CLE_CT1QBA              0x0164
#define CLE_CT0QEA              0x0168
#define CLE_CT1QEA              0x016c
#define CLE_CT0QMA              0x0170
#define CLE_CT0QMS              0x0174
#define PTB_BPOA                0x0308          /* more memory for the binner: address, size */
#define PTB_BPOS                0x030c
#define CORE_ERR_STAT           0x0f20

#define V3D_PAGE                4096U
#define V3D_PT_ENTRIES          (1U << 20)      /* 4 GiB of V3D addresses */
#define PTE_VALID               (1U << 28)
#define PTE_WRITEABLE           (1U << 29)
#define TEXTURE_RGBA8           4

/* Linux's include/uapi/drm/v3d_drm.h and drm.h, as Mesa 25.0 has them: the requests' numbers and structures. */
enum {
	kGemClose = 0x09,
	kSubmitCL = 0x40, kWaitBO, kCreateBO, kMmapBO, kGetParam, kGetBOOffset, kSubmitTFU, kSubmitCSD,
	kSyncobjCreate = 0xbf, kSyncobjDestroy, kSyncobjToFD, kSyncobjFromFD, kSyncobjWait,
	/* not Linux's (userland/mesa/tvpi-drm): the job a syncobj stands for, read and set */
	kSyncGet = 0xe0, kSyncSet,
	/* ...and an IOSurface's pixels as a buffer */
	kSurfaceOpen,
};
struct drm_gem_close {
	uint32_t handle, pad;
};
struct drm_v3d_submit_cl {
	uint32_t bcl_start, bcl_end, rcl_start, rcl_end;
	uint32_t in_sync_bcl, in_sync_rcl, out_sync;
	uint32_t qma, qms, qts;         /* the binner's memory for its lists, and for its state */
	uint64_t bo_handles;
	uint32_t bo_handle_count, flags, perfmon_id, pad;
	uint64_t extensions;
};
#define DRM_V3D_SUBMIT_CL_FLUSH_CACHE   0x01
struct drm_v3d_wait_bo {
	uint32_t handle, pad;
	uint64_t timeout_ns;
};
struct drm_v3d_create_bo {
	uint32_t size, flags, handle, offset;
};
struct drm_v3d_mmap_bo {
	uint32_t handle, flags;
	uint64_t offset;
};
enum {
	kParamUIFCFG, kParamHubIdent1, kParamHubIdent2, kParamHubIdent3, kParamCoreIdent0, kParamCoreIdent1, kParamCoreIdent2,
	kParamTFU, kParamCSD, kParamCacheFlush, kParamPerfmon, kParamMultisync, kParamCPUQueue, kParamMaxPerfCounters,
	kParamSuperPages,
};
struct drm_v3d_get_param {
	uint32_t param, pad;
	uint64_t value;
};
struct drm_v3d_get_bo_offset {
	uint32_t handle, offset;
};
struct drm_v3d_submit_tfu {
	uint32_t icfg, iia, iis, ica, iua, ioa, ios, coef[4];
	uint32_t bo_handles[4];
	uint32_t in_sync, out_sync, flags;
	uint64_t extensions;
	struct {
		uint32_t ioc, pad;
	} v71;
};
struct drm_syncobj_create {
	uint32_t handle, flags;
};
struct drm_syncobj_destroy {
	uint32_t handle, pad;
};
struct drm_syncobj_wait {
	uint64_t handles;
	int64_t timeout_nsec;           /* (here: from now. Linux's is a time; tvpi_drm.c takes the difference) */
	uint32_t count_handles, flags, first_signaled, pad;
	uint64_t deadline_nsec;
};
#define DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL 0x01
struct tvpi_v3d_sync {
	uint32_t handle, pad;
	uint64_t job;
};

struct tvpi_v3d_surface {
	uint32_t surface;               /* the IOSurface's ID; the rest is the answer */
	uint32_t handle;
	uint32_t offset;                /* the buffer's address for the V3D */
	uint32_t size;                  /* its bytes */
	uint32_t first;                 /* where the first pixel is in it */
	uint32_t width, height, stride, format;
};

struct V3DBuffer {
	IOMemoryDescriptor * memory;
	MiniIOSurface * surface;        /* whose pixels it is (held), or NULL: memory of its own */
	V3DBuffer * nextOfSurfaces;     /* gSurfaceBuffers */
	uint32_t size;                  /* bytes */
	uint32_t at;                    /* its address for the V3D */
	uint32_t references;            /* a program's handle, and each job in the queue that names it */
	uint64_t job;                   /* the latest job that names it */
	V3DBuffer * next;               /* in a list of buffers on their way out, or in the pool */
	IOMemoryMap * kernelMap;        /* the kernel's mapping of memory of its own (NULL: a surface's) */
	uint64_t pooledAt;              /* microseconds, when it went into the pool */
	uint64_t owner;                 /* the task (its unique id) whose it was last: what is in it is that task's */
	bool writable;                  /* the V3D may write it */
};

struct V3DJob {
	V3DJob * next;
	uint64_t number;
	bool forTFU;
	struct drm_v3d_submit_cl cl;
	struct drm_v3d_submit_tfu tfu;
	V3DBuffer ** buffers;
	uint32_t bufferCount;
	uint64_t queuedAt;              /* microseconds */
	bool queueWasEmpty;             /* (the V3D had nothing to do when it came) */
	int pid;                        /* the program that handed it in */
};

extern "C" int proc_selfpid(void);
extern "C" void proc_name(int pid, char * buf, int size);

#define V3D_SLOT                0x20000U        /* a buffer's address is a multiple of 128 KiB (as Linux has it) */
#define V3D_SLOTS               (1U << 15)
#define V3D_BUFFER_MOST         (512U << 20)
#define V3D_OVERFLOW            (256U << 10)    /* what the binner gets when it wants more */
#define V3D_STALL_US            500000          /* a job that has not moved in this time is given up */

static vm_offset_t gPM, gCM, gHub, gCore, gASB;
static uint32_t gBreak;
static IOBufferMemoryDescriptor * gPTMemory, * gScratchMemory;
static uint32_t * gPT;
static struct {
	uint32_t uifcfg, hub1, hub2, hub3, core0, core1, core2;
} gIdent;

static IOLock * gLock;          /* the queue, the programs' tables, the buffers' counts */
static IOLock * gMMULock;       /* the page table, the V3D's addresses, and the registers that are not a job's (MMU, power) */
static bool gReady;             /* programs may come */
static bool gDead;              /* the V3D did not come back from a reset: its registers are not touched again */
static uint32_t gSlots[V3D_SLOTS / 32] = { 1 }; /* (address 0 is nobody's) */
static uint32_t gSlotNext = 1;
static V3DBuffer * gSurfaceBuffers;     /* the buffers that are a surface's pixels, with gLock */
static V3DJob * gFirst, * gLast;
static uint64_t gQueued, gDone; /* the number of the last job taken, and of the last one over */
static IOBufferMemoryDescriptor * gDonePage;    /* gDone, for programs to read (TVPI_V3D_DONE_PAGE) */
static volatile uint64_t * gDoneShared;
#define TVPI_V3D_DONE_PAGE      0x40000000U     /* (the type of client memory; buffers' handles are below 65537) */
static IOService * gInterruptNub;
static uint32_t gInterruptEvent;
/* the status registers are read this often, interrupt or not: 250 us, so that a frame of some ten jobs does not wait ten
 * milliseconds for them where no interrupt comes (boot-arg v3d_poll_us; v3d_poll_ms, as before, in milliseconds) */
static uint32_t gPollUs = 250;
static struct {
	uint64_t lists, tfus, binUs, renderUs, tfuUs, failed, resets, outOfMemory, violations, byInterrupt, byTime, interrupts;
	uint32_t buffers, violationAt, violationStatus;
	uint64_t bufferBytes;
	uint64_t surfaces, surfacesRefused, surfaceJobs, shownWaits;
	/* tvpi: each list's time, by how long (< 100 us, 250, 500, 1000, 2000, 4000, 8000, more), and how its end was seen:
	 * while spinning, woken by the interrupt, or woken by time (the V3D idle up to gPollUs before that) */
	uint64_t binBy[8], renderBy[8], endSpinning, endByInterrupt, endByTime;
	/* tvpi: render lists by the pixels they cover (< 16 K, 64 K, 256 K, 1 M, more; and not said), as Mesa says in
	 * SUBMIT_CL's pad (tvpi: the thousands of pixels, and bits for load, store, clear), and the microseconds they took;
	 * those that load what was there before; by the program that handed them in; and the longest */
	uint64_t renderBySize[6], renderUsBySize[6], renderLoads, renderLoadsUs, renderPixelsK;
	struct { int pid; uint64_t lists, us; } renderByPid[6];
	uint64_t renderMostUs;
	uint32_t renderMostBytes;
	int renderMostPid;
	/* buffers made (CREATE_BO): how many, their bytes, the microseconds it took in all and the longest (since the last line) */
	uint64_t made, madeBytes, madeUs, madeMostUs;
	uint64_t madeWireUs, madeMapUs, madeFlushUs, madeMMUUs;  /* (where madeUs went) */
	uint64_t zeroChecked, notZero;                          /* (boot-arg v3d_zerocheck=1) */
	uint64_t poolEvicted;
	uint64_t madeLockUs, mmuFillUs, mmuFlushUs;              /* (of the page table step) */
	uint64_t submits, submitUs, submitMostUs;               /* inside submit(), in the program's thread */
	uint64_t idleStarts, idleLagUs, idleLagMostUs;          /* queued to an idle V3D: until the job thread began it */
	/* buffers taken from the pool instead (and the microseconds that took), and those in it now */
	uint64_t reused, reusedUs, reusedZeroed;               /* (zeroed: it was another task's) */
	uint32_t pooled;
	uint64_t pooledBytes;
} gStat;

/*
 * Buffers nobody refers to, kept with their memory wired, mapped and at their V3D address, for the next one asked for of
 * the same size or up to a quarter smaller (the smallest that fits is taken; Mesa keeps its own size): Mesa frees what it has not used for a second, and makes it again a moment later, and a buffer made
 * costs pages found, wired and zeroed, a kernel mapping, and the V3D's page table written. Only memory of its own, that
 * no program has mapped any more. With gMMULock; at most V3D_POOL_MOST bytes (the oldest go to make room: newest
 * first in the list), none of them older than V3D_POOL_AGE.
 */
static V3DBuffer * gPool;
#define V3D_POOL_MOST           (64ULL << 20)
#define V3D_POOL_AGE            (5 * USEC_PER_SEC)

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
bridge(uint32_t reg, const char * name, bool on)
{
	wr(gASB, reg, PM_PASSWORD | (rd(gASB, reg) & ~ASB_REQ_STOP) | (on ? 0 : ASB_REQ_STOP));
	if (!waitFor(gASB, reg, ASB_ACK, on ? 0 : ASB_ACK, 10)) {
		hakios_tl("v3d: the %s bridge does not %s (%x)\n", name, on ? "start" : "stop", rd(gASB, reg));
		return false;
	}
	return true;
}

/* The registers, and the clock the firmware runs the V3D at: asked for, at its fastest. */
static bool
registers(void)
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
	return true;
}

/* Linux's bcm2835_asb_power_on() for the V3D. `first`: told step by step, and left alone if it is on already. */
static bool
powerOn(bool first)
{
	if (first) {
		hakios_tl("v3d: reading the bridge\n");
		uint32_t id = rd(gASB, ASB_AXI_BRDG_ID), master = rd(gASB, ASB_V3D_M_CTRL), slave = rd(gASB, ASB_V3D_S_CTRL);
		hakios_tl("v3d: bridge id %08x (\"BRDG\" is 62726467), master %x, slave %x\n", id, master, slave);
		if ((rd(gPM, PM_GRAFX) & PM_V3DRSTN) && !(master & (ASB_REQ_STOP | ASB_ACK)) && !(slave & (ASB_REQ_STOP | ASB_ACK)) &&
		    (rd(gCM, CM_V3DCTL) & CM_ENABLE)) {
			hakios_tl("v3d: already out of reset, with its clock and its bridges\n");
			return true;
		}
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
	if (first) {
		hakios_tl("v3d: out of reset: PM_GRAFX %08x, CM_V3DCTL %08x, CM_V3DDIV %08x\n", rd(gPM, PM_GRAFX), rd(gCM, CM_V3DCTL),
		    rd(gCM, CM_V3DDIV));
	}
	if (!(rd(gPM, PM_GRAFX) & PM_V3DRSTN)) {
		hakios_tl("v3d: PM_GRAFX did not take the reset bit\n");
		return false;
	}
	if (gBreak != 1 && (!bridge(ASB_V3D_M_CTRL, "master", true) || !bridge(ASB_V3D_S_CTRL, "slave", true))) {
		return false;
	}
	if (first) {
		hakios_tl("v3d: bridges on: master %x, slave %x\n", rd(gASB, ASB_V3D_M_CTRL), rd(gASB, ASB_V3D_S_CTRL));
	}
	return true;
}

/* Linux's bcm2835_asb_power_off(): the bridges stopped, the clock off, into reset. */
static void
powerOff(void)
{
	(void) bridge(ASB_V3D_S_CTRL, "slave", false);
	(void) bridge(ASB_V3D_M_CTRL, "master", false);
	wr(gCM, CM_V3DCTL, PM_PASSWORD | (rd(gCM, CM_V3DCTL) & ~CM_ENABLE));
	(void) waitFor(gCM, CM_V3DCTL, CM_BUSY, 0, 10);
	wr(gPM, PM_GRAFX, PM_PASSWORD | (rd(gPM, PM_GRAFX) & ~PM_V3DRSTN));
	IODelay(10);
}

/*
 * What the V3D forgets in a reset. A flush of the texture cache is always of all of it; the interrupts of the core
 * and of the hub are unmasked as Linux has them (the line is the interrupt controller's to keep quiet).
 */
static void
hardwareState(void)
{
	wr(gCore, CORE_L2TFLSTA, 0);
	wr(gCore, CORE_L2TFLEND, ~0U);
	wr(gCore, CORE_INT_CLR, CORE_INTS);
	wr(gCore, CORE_INT_MSK_SET, ~CORE_INTS);
	wr(gCore, CORE_INT_MSK_CLR, CORE_INTS);
	wr(gHub, HUB_INT_CLR, HUB_INTS);
	wr(gHub, HUB_INT_MSK_SET, ~HUB_INTS);
	wr(gHub, HUB_INT_MSK_CLR, HUB_INTS);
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
	gIdent.uifcfg = rd(gHub, HUB_UIFCFG);
	gIdent.hub1 = hub1;
	gIdent.hub2 = hub2;
	gIdent.hub3 = hub3;
	gIdent.core0 = core0;
	gIdent.core1 = core1;
	gIdent.core2 = core2;
	hardwareState();
	hakios_tl("v3d: interrupts: core status %x, masked %x; hub status %x, masked %x\n", rd(gCore, CORE_INT_STS),
	    rd(gCore, CORE_INT_MSK_STS), rd(gHub, HUB_INT_STS), rd(gHub, HUB_INT_MSK_STS));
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

/* With gMMULock (or before there is anybody else). */
static bool
mmuFlush(void)
{
	if (gDead) {
		return false;
	}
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

/* The MMU's registers: the table, and the page that an address without one reads. */
static bool
mmuRegisters(void)
{
	addr64_t table = gPTMemory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone);
	addr64_t scratch = gScratchMemory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone);
	wr(gHub, MMU_PT_PA_BASE, (uint32_t) (table >> 12));
	wr(gHub, MMU_CTL, MMU_CTL_ON);
	wr(gHub, MMU_ILLEGAL_ADDR, (uint32_t) (scratch >> 12) | MMU_ILLEGAL_ADDR_ENABLE);
	wr(gHub, MMUC_CONTROL, MMUC_CONTROL_ENABLE);
	return mmuFlush();
}

static bool
mmuOn(void)
{
	gPTMemory = memoryInOnePiece(V3D_PT_ENTRIES * sizeof(uint32_t));
	gScratchMemory = memoryInOnePiece(page_size);
	if (gDonePage == NULL) {
		gDonePage = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionInOut | kIOMemoryKernelUserShared,
		    page_size, page_size);
		if (gDonePage != NULL) {
			bzero(gDonePage->getBytesNoCopy(), page_size);
			gDoneShared = (volatile uint64_t *) gDonePage->getBytesNoCopy();
		}
	}
	if (gPTMemory == NULL || gScratchMemory == NULL) {
		hakios_tl("v3d: no memory in one piece for the page table (%p) or the scratch page (%p)\n", gPTMemory, gScratchMemory);
		return false;
	}
	gPT = (uint32_t *) gPTMemory->getBytesNoCopy();
	hakios_tl("v3d: page table at %#llx, scratch page at %#llx; turning the MMU on\n",
	    gPTMemory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone), gScratchMemory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone));
	bool ok = mmuRegisters();
	hakios_tl("v3d: MMU %s: MMU_CTL %08x, table register %08x, MMUC_CONTROL %08x\n", ok ? "on" : "NOT on", rd(gHub, MMU_CTL),
	    rd(gHub, MMU_PT_PA_BASE), rd(gHub, MMUC_CONTROL));
	return ok;
}

/* Memory at a V3D address (a multiple of 4096), or taken out again. With gMMULock. False: a page the V3D cannot have. */
static bool
mmuMap(uint32_t address, IOMemoryDescriptor * memory, bool writable, bool mapped)
{
	IOByteCount length = memory->getLength();
	bool all = true;
	const uint64_t mmuBegan = microseconds();
	/* a physically contiguous run at a time (getPhysicalSegment() searches from the start: once per run, not per page) */
	for (IOByteCount offset = 0; offset < length;) {
		IOByteCount run = V3D_PAGE;
		addr64_t physical = mapped ? memory->getPhysicalSegment(offset, &run, kIOMemoryMapperNone) : 0;
		if (!mapped || physical == 0 || run < V3D_PAGE) {
			run = V3D_PAGE;
		}
		run &= ~(IOByteCount) (V3D_PAGE - 1);
		for (IOByteCount o = 0; o < run && offset + o < length; o += V3D_PAGE) {
			addr64_t p = physical + o;
			bool fits = physical != 0 && (p >> 12) < (1U << 24);    /* an entry holds 24 bits of page number */
			gPT[(address + offset + o) >> 12] = !mapped || !fits ? 0 : PTE_VALID | (writable ? PTE_WRITEABLE : 0) | (uint32_t) (p >> 12);
			all = all && (fits || !mapped);
		}
		offset += run;
	}
	static int ptCheck = -1;
	if (ptCheck < 0) {
		ptCheck = 0;
		(void) PE_parse_boot_argn("v3d_ptcheck", &ptCheck, sizeof(ptCheck));
	}
	if (ptCheck && mapped) {
		/* (boot-arg v3d_ptcheck=1: every entry against the page's own lookup, as this was done before) */
		static uint64_t checked, wrong;
		for (IOByteCount offset = 0; offset < length; offset += V3D_PAGE) {
			addr64_t physical = memory->getPhysicalSegment(offset, NULL, kIOMemoryMapperNone);
			uint32_t want = physical == 0 || (physical >> 12) >= (1U << 24) ? 0 :
			    PTE_VALID | (writable ? PTE_WRITEABLE : 0) | (uint32_t) (physical >> 12);
			checked++;
			if (gPT[(address + offset) >> 12] != want && wrong++ < 4) {
				hakios_tl("v3d: page table check: entry %x is %x, not %x\n", (uint32_t) ((address + offset) >> 12),
				    gPT[(address + offset) >> 12], want);
			}
		}
		static uint64_t toldAt;
		if (checked - toldAt >= 4096) {
			toldAt = checked;
			hakios_tl("v3d: page table check: %llu entries checked, %llu wrong\n", checked, wrong);
		}
	}
	FlushPoC_DcacheRegion((vm_offset_t) &gPT[address >> 12], (length >> 12) * sizeof(uint32_t));
	__asm__ volatile ("dsb sy" ::: "memory");
	const uint64_t filled = microseconds();
	(void) mmuFlush();
	gStat.mmuFillUs += filled - mmuBegan;
	gStat.mmuFlushUs += microseconds() - filled;
	return all;
}

/* With gMMULock: so much of the V3D's addresses, or 0. */
static uint32_t
addressTake(uint32_t size)
{
	uint32_t want = (size + V3D_SLOT - 1) / V3D_SLOT;
	for (int pass = 0; pass < 2; pass++) {
		uint32_t run = 0;
		for (uint32_t slot = pass == 0 ? gSlotNext : 1; slot < V3D_SLOTS; slot++) {
			run = (gSlots[slot / 32] & (1U << (slot % 32))) ? 0 : run + 1;
			if (run == want) {
				uint32_t first = slot + 1 - want;
				for (uint32_t i = first; i <= slot; i++) {
					gSlots[i / 32] |= 1U << (i % 32);
				}
				gSlotNext = slot + 1 < V3D_SLOTS ? slot + 1 : 1;
				return first * V3D_SLOT;
			}
		}
	}
	return 0;
}

static void
addressGive(uint32_t address, uint32_t size)
{
	uint32_t first = address / V3D_SLOT, count = (size + V3D_SLOT - 1) / V3D_SLOT;
	for (uint32_t i = first; i < first + count; i++) {
		gSlots[i / 32] &= ~(1U << (i % 32));
	}
}

/*
 * A buffer with one reference. The memory is no task's (pageable, wired here by prepare(), mapped into the program
 * that asks for it), and not cached: write-combined, as Linux's v3d has its buffers. Its pages came with zeroes
 * (the VM's zero fill, written through the CPU's cache): they are pushed out of the cache through a passing kernel
 * mapping, before the V3D writes to the memory under them. They are not zeroed a second time.
 */
static V3DBuffer *
bufferMake(uint32_t size, bool writable)
{
	if (size == 0 || size > V3D_BUFFER_MOST || gDead) {
		return NULL;
	}
	size = (size + 0x3fffU) & ~0x3fffU;             /* whole pages of the programs' (16 KiB) */
	const uint64_t madeBegan = microseconds();
	V3DBuffer * b = NULL;

	IOLockLock(gMMULock);
	V3DBuffer ** best = NULL;
	for (V3DBuffer ** at = &gPool; *at != NULL; at = &(*at)->next) {
		uint32_t has = (*at)->size;
		if (has >= size && has - size <= size / 4 && (*at)->writable == writable && (best == NULL || has < (*best)->size)) {
			best = at;
			if (has == size) {
				break;
			}
		}
	}
	if (best != NULL) {
		b = *best;
		*best = b->next;
		size = b->size;
		gStat.pooled--;
		gStat.pooledBytes -= size;
		gStat.buffers++;
		gStat.bufferBytes += size;
	}
	IOLockUnlock(gMMULock);
	if (b != NULL) {
		/*
		 * Back to the task that had it: as it was. Mesa's own cache of buffers gives back what it had in it, so Mesa
		 * never counts on a new buffer being zeroes. To another task: zeroes (what the last one left is not the next
		 * one's), out of the processor's cache. (The writes are through a write-combined mapping: that is slow, about
		 * 1 ms for 2 MB on the Pi.)
		 */
		static int zeroAlways = -1;
		if (zeroAlways < 0) {
			zeroAlways = 0;
			(void) PE_parse_boot_argn("v3d_zeroreuse", &zeroAlways, sizeof(zeroAlways));        /* (as before) */
		}
		const uint64_t me = get_task_uniqueid(current_task());
		const bool zeroed = b->owner != me || zeroAlways;
		if (zeroed) {
			bzero((void *) b->kernelMap->getVirtualAddress(), size);
			FlushPoC_DcacheRegion((vm_offset_t) b->kernelMap->getVirtualAddress(), size);
			b->owner = me;
		}
		b->references = 1;
		b->job = 0;
		b->next = NULL;
		b->pooledAt = 0;
		const uint64_t took = microseconds() - madeBegan;
		IOLockLock(gMMULock);
		gStat.reused++;
		gStat.reusedUs += took;
		gStat.reusedZeroed += zeroed;
		IOLockUnlock(gMMULock);
		return b;
	}

	b = IONewZero(V3DBuffer, 1);
	if (b == NULL) {
		return NULL;
	}
	b->memory = IOBufferMemoryDescriptor::inTaskWithOptions(NULL, kIODirectionInOut | kIOMemoryPageable | kIOMapWriteCombineCache,
	    size, page_size);
	if (b->memory != NULL && b->memory->prepare() != kIOReturnSuccess) {
		OSSafeReleaseNULL(b->memory);
	}
	const uint64_t wired = microseconds();
	IOMemoryMap * passing = b->memory != NULL ? b->memory->map(kIOMapAnywhere) : NULL;
	const uint64_t mapped = microseconds();
	uint64_t flushed = mapped;
	if (passing != NULL) {
		FlushPoC_DcacheRegion((vm_offset_t) passing->getVirtualAddress(), size);
		flushed = microseconds();
		static int zeroCheck = -1;
		if (zeroCheck < 0) {
			zeroCheck = 0;
			(void) PE_parse_boot_argn("v3d_zerocheck", &zeroCheck, sizeof(zeroCheck));
		}
		if (zeroCheck) {
			/* (that the VM's pages came zeroed, as the above relies on) */
			const uint64_t * w = (const uint64_t *) passing->getVirtualAddress();
			uint64_t any = 0;
			for (uint32_t i = 0; i < size / 8; i++) {
				any |= w[i];
			}
			gStat.zeroChecked++;
			if (any != 0 && gStat.notZero++ < 4) {
				hakios_tl("v3d: a new buffer of %u bytes was not all zeroes\n", size);
			}
		}
		b->kernelMap = passing;
		b->owner = get_task_uniqueid(current_task());
		b->writable = writable;
		b->size = size;
		b->references = 1;
		IOLockLock(gMMULock);
		gStat.madeLockUs += microseconds() - flushed;
		b->at = addressTake(size);
		if (b->at != 0 && !mmuMap(b->at, b->memory, writable, true)) {
			(void) mmuMap(b->at, b->memory, false, false);
			addressGive(b->at, size);
			b->at = 0;
		}
		if (b->at != 0) {
			const uint64_t took = microseconds() - madeBegan;

			gStat.buffers++;
			gStat.bufferBytes += size;
			gStat.made++;
			gStat.madeBytes += size;
			gStat.madeUs += took;
			gStat.madeMostUs = took > gStat.madeMostUs ? took : gStat.madeMostUs;
			gStat.madeWireUs += wired - madeBegan;
			gStat.madeMapUs += mapped - wired;
			gStat.madeFlushUs += flushed - mapped;
			gStat.madeMMUUs += microseconds() - flushed;
		}
		IOLockUnlock(gMMULock);
	}
	if (b->at == 0) {
		static uint32_t told;
		if (told++ < 8) {
			hakios_tl("v3d: no buffer of %u bytes (%s; %u buffers, %llu MB)\n", size, b->memory == NULL ? "no memory" :
			    passing == NULL ? "no kernel mapping" : "no V3D addresses, or pages the V3D cannot reach", gStat.buffers,
			    gStat.bufferBytes >> 20);
		}
		OSSafeReleaseNULL(b->kernelMap);
		if (b->memory != NULL) {
			b->memory->complete();
			b->memory->release();
		}
		IODelete(b, V3DBuffer, 1);
		return NULL;
	}
	return b;
}

/*
 * A buffer with one reference that is the pixels of IOSurface SID: the pages after the surface's page of shared state,
 * as they are. Only a surface of memory of its own (not one made around its maker's memory, which may be anything and
 * may move), in one plane. The surface is held for as long as the buffer is.
 */
static V3DBuffer *
bufferOfSurface(uint32_t sid, struct tvpi_v3d_surface * answer)
{
	MiniIOSurface * s = gDead ? NULL : MiniIOSurfaceCopy(sid);
	const IOByteCount length = s != NULL && s->memory != NULL && s->memory->getLength() > (IOByteCount) PAGE_SIZE ?
	    s->memory->getLength() - PAGE_SIZE : 0;
	V3DBuffer * b = NULL;

	if (s != NULL && s->client == NULL && s->info.planeCount == 0 && s->info.allocSize != 0 && s->info.allocSize <= length &&
	    length <= V3D_BUFFER_MOST) {
		b = IONewZero(V3DBuffer, 1);
	}
	if (b != NULL) {
		b->memory = IOSubMemoryDescriptor::withSubRange(s->memory, PAGE_SIZE, length, kIODirectionInOut);
		if (b->memory != NULL && b->memory->prepare() != kIOReturnSuccess) {
			OSSafeReleaseNULL(b->memory);
		}
	}
	if (b != NULL && b->memory != NULL) {
		/* (zeroes, or a frame the processor drew: in memory, and out of its cache, before the V3D writes underneath) */
		FlushPoC_DcacheRegion((vm_offset_t) s->kpixels, length);
		b->size = ((uint32_t) length + V3D_PAGE - 1) & ~(V3D_PAGE - 1);
		b->references = 1;
		IOLockLock(gMMULock);
		b->at = addressTake(b->size);
		if (b->at != 0 && !mmuMap(b->at, b->memory, true, true)) {
			(void) mmuMap(b->at, b->memory, false, false);
			addressGive(b->at, b->size);
			b->at = 0;
		}
		if (b->at != 0) {
			gStat.buffers++;
			gStat.bufferBytes += b->size;
			gStat.surfaces++;
		}
		IOLockUnlock(gMMULock);
		if (b->at == 0) {
			b->memory->complete();
		}
	}
	if (b == NULL || b->memory == NULL || b->at == 0) {
		static uint32_t told;
		if (told++ < 8) {
			hakios_tl("v3d: surface %u is not made a buffer (%s)\n", sid, s == NULL ? "no such surface" : b == NULL ?
			    "its maker's memory, or planes, or too big" : b->memory == NULL ? "its memory is not held" :
			    "no V3D addresses, or pages the V3D cannot reach");
		}
		gStat.surfacesRefused++;
		if (b != NULL) {
			OSSafeReleaseNULL(b->memory);
			IODelete(b, V3DBuffer, 1);
		}
		if (s != NULL) {
			MiniIOSurfaceDrop(s);
		}
		return NULL;
	}
	b->surface = s;
	answer->offset = b->at;
	answer->size = b->size;
	answer->first = s->info.offset;
	answer->width = s->info.width;
	answer->height = s->info.height;
	answer->stride = s->info.bytesPerRow;
	answer->format = s->info.pixelFormat;
	IOLockLock(gLock);
	b->nextOfSurfaces = gSurfaceBuffers;
	gSurfaceBuffers = b;
	IOLockUnlock(gLock);
	return b;
}

/*
 * Buffers nobody refers to any more (a list by `next`): into the pool, or freed. Without gLock. Into the pool only if
 * no program still has it mapped: then the buffer, and its kernel mapping, are all that hold its memory.
 */
static void
buffersFree(V3DBuffer * list)
{
	V3DBuffer * evicted = NULL;

	while (list != NULL) {
		V3DBuffer * b = list;
		list = b->next;
		IOLockLock(gMMULock);
		gStat.buffers--;
		gStat.bufferBytes -= b->size;
		if (b->kernelMap != NULL && !gDead && b->memory->getRetainCount() == 2 && b->size <= V3D_POOL_MOST / 4) {
			/* room: the oldest (at the end of the list) go back to the system's memory */
			while (gStat.pooledBytes + b->size > V3D_POOL_MOST && gPool != NULL) {
				V3DBuffer ** last = &gPool;
				while ((*last)->next != NULL) {
					last = &(*last)->next;
				}
				V3DBuffer * old = *last;
				*last = NULL;
				gStat.pooled--;
				gStat.pooledBytes -= old->size;
				gStat.poolEvicted++;
				(void) mmuMap(old->at, old->memory, false, false);
				addressGive(old->at, old->size);
				old->next = evicted;            /* (freed at the end, without the lock) */
				evicted = old;
			}
			b->pooledAt = microseconds();
			b->next = gPool;
			gPool = b;
			gStat.pooled++;
			gStat.pooledBytes += b->size;
			IOLockUnlock(gMMULock);
			continue;
		}
		(void) mmuMap(b->at, b->memory, false, false);
		addressGive(b->at, b->size);
		IOLockUnlock(gMMULock);
		OSSafeReleaseNULL(b->kernelMap);
		b->memory->complete();
		b->memory->release();
		if (b->surface != NULL) {
			MiniIOSurfaceDrop(b->surface);
		}
		IODelete(b, V3DBuffer, 1);
	}
	while (evicted != NULL) {
		V3DBuffer * b = evicted;
		evicted = b->next;
		OSSafeReleaseNULL(b->kernelMap);
		b->memory->complete();
		b->memory->release();
		IODelete(b, V3DBuffer, 1);
	}
}

/* The pool's buffers older than V3D_POOL_AGE (all of them: everything), freed. Without gLock or gMMULock. */
static void
poolTrim(bool everything)
{
	V3DBuffer * old = NULL;
	const uint64_t now = microseconds();

	IOLockLock(gMMULock);
	for (V3DBuffer ** at = &gPool; *at != NULL;) {
		V3DBuffer * b = *at;
		if (everything || gDead || now - b->pooledAt > V3D_POOL_AGE) {
			*at = b->next;
			gStat.pooled--;
			gStat.pooledBytes -= b->size;
			(void) mmuMap(b->at, b->memory, false, false);
			addressGive(b->at, b->size);
			b->next = old;
			old = b;
		} else {
			at = &b->next;
		}
	}
	IOLockUnlock(gMMULock);
	while (old != NULL) {
		V3DBuffer * b = old;
		old = b->next;
		OSSafeReleaseNULL(b->kernelMap);
		b->memory->complete();
		b->memory->release();
		IODelete(b, V3DBuffer, 1);
	}
}

/* With gLock: one reference less; the buffer goes on the list if it was the last. */
static void
bufferDrop(V3DBuffer * b, V3DBuffer ** list)
{
	if (--b->references == 0) {
		for (V3DBuffer ** at = &gSurfaceBuffers; b->surface != NULL && *at != NULL; at = &(*at)->nextOfSurfaces) {
			if (*at == b) {
				*at = b->nextOfSurfaces;
				break;
			}
		}
		b->next = *list;
		*list = b;
	}
}

/* The V3D's line. It is kept quiet (by the interrupt controller, not by the V3D's masks) until the thread waits again. */
static void
v3dInterrupt(OSObject *, void *, IOService * nub, int source)
{
	(void) nub->disableInterrupt(source);
	gStat.interrupts++;
	thread_wakeup((event_t) &gInterruptEvent);
}

static void
interruptStart(void)
{
	uint32_t wanted = 1;
	if (PE_parse_boot_argn("v3d_irq", &wanted, sizeof(wanted)) && wanted == 0) {
		hakios_tl("v3d: no interrupt (boot-arg v3d_irq=0): the status registers are read every %u us\n", gPollUs);
		return;
	}
	mach_timespec_t patience = { 5, 0 };
	BCM2711InterruptController * controller = OSDynamicCast(BCM2711InterruptController,
	    IOService::waitForService(IOService::serviceMatching("BCM2711InterruptController"), &patience));
	const OSSymbol * name = controller != NULL ? IODTInterruptControllerName(controller->getProvider()) : NULL;
	const bcm2711_irq_spec spec = { 32 + 74, kIOInterruptTypeLevel, 0xa0, 0 };       /* SPI 74 (Linux's bcm2711.dtsi) */
	IOService * nub = new IOService;
	OSArray * controllers = OSArray::withCapacity(1), * specifiers = OSArray::withCapacity(1);
	OSData * data = OSData::withBytes(&spec, sizeof(spec));
	bool ok = name != NULL && nub != NULL && nub->init() && controllers != NULL && specifiers != NULL && data != NULL &&
	    controllers->setObject(name) && specifiers->setObject(data) && nub->setProperty(gIOInterruptControllersKey, controllers) &&
	    nub->setProperty(gIOInterruptSpecifiersKey, specifiers) &&
	    nub->registerInterrupt(0, NULL, &v3dInterrupt, NULL) == kIOReturnSuccess;
	OSSafeReleaseNULL(controllers);
	OSSafeReleaseNULL(specifiers);
	OSSafeReleaseNULL(data);
	OSSafeReleaseNULL(name);
	if (!ok) {
		hakios_tl("v3d: no interrupt (controller %p): the status registers are read every %u us\n", controller, gPollUs);
		OSSafeReleaseNULL(nub);
		return;
	}
	gInterruptNub = nub;
}

/* Until the V3D's interrupt, or for a moment (gPollUs). What happened is in the status registers either way. */
static bool gLastWakeByInterrupt;

static void
interruptWait(void)
{
	assert_wait_timeout((event_t) &gInterruptEvent, THREAD_UNINT, gPollUs, NSEC_PER_USEC);
	if (gInterruptNub != NULL) {
		/* (an interrupt that is waiting comes now, and this thread does not block) */
		(void) gInterruptNub->enableInterrupt(0);
	}
	if (thread_block(THREAD_CONTINUE_NULL) == THREAD_AWAKENED) {
		gStat.byInterrupt++;
		gLastWakeByInterrupt = true;
	} else {
		gStat.byTime++;
		gLastWakeByInterrupt = false;
	}
}

/* Linux's v3d_reset(), for a job that has stopped: off and on again, and what the V3D has forgotten. */
static void
reset(const char * why)
{
	hakios_tl("v3d: %s: resetting the V3D (core status %x, errors %x, binner at %x, renderer at %x; hub status %x, TFU_CS %x, "
	    "MMU_CTL %x, violation at %x)\n", why, rd(gCore, CORE_INT_STS), rd(gCore, CORE_ERR_STAT), rd(gCore, CLE_CT0CA),
	    rd(gCore, CLE_CT0CA + 4), rd(gHub, HUB_INT_STS), rd(gHub, TFU_CS), rd(gHub, MMU_CTL), rd(gHub, MMU_VIO_ADDR));
	IOLockLock(gMMULock);
	if (gInterruptNub != NULL) {
		(void) gInterruptNub->disableInterrupt(0);
	}
	wr(gCore, CORE_INT_MSK_SET, ~0U);
	wr(gHub, HUB_INT_MSK_SET, ~0U);
	powerOff();
	if (powerOn(false)) {
		hardwareState();
		gDead = !mmuRegisters();
	} else {
		gDead = true;
	}
	gStat.resets++;
	IOLockUnlock(gMMULock);
	if (gDead) {
		hakios_tl("v3d: the V3D did not come back: no more jobs\n");
	}
}

/* The MMU's complaints (the V3D used an address without a page, or wrote to a page it may only read): told, and cleared. */
static void
hubErrors(void)
{
	uint32_t status = rd(gHub, HUB_INT_STS) & (HUB_INT_MMU_CAP | HUB_INT_MMU_PTI | HUB_INT_MMU_WRV);
	if (status == 0) {
		return;
	}
	gStat.violationAt = rd(gHub, MMU_VIO_ADDR);
	gStat.violationStatus = status;
	uint32_t id = rd(gHub, MMU_VIO_ID);
	wr(gHub, HUB_INT_CLR, status);
	wr(gHub, MMU_CTL, rd(gHub, MMU_CTL));
	if (gStat.violations++ < 16) {
		hakios_tl("v3d: MMU: %s%s%sat %x (unit %u)\n", (status & HUB_INT_MMU_WRV) ? "write to a read-only page " : "",
		    (status & HUB_INT_MMU_PTI) ? "no page " : "", (status & HUB_INT_MMU_CAP) ? "address too high " : "",
		    gStat.violationAt, id >> 5);
	}
}

/* Linux's v3d_invalidate_caches() for the V3D 4.2: the texture cache, then the slices' caches. */
static void
cachesInvalidate(void)
{
	wr(gCore, CORE_L2TCACTL, CORE_L2TCACTL_L2TFLS | CORE_L2TCACTL_FLM_FLUSH);
	wr(gCore, CORE_SLCACTL, 0x0f0f0f0f);
}

/* Linux's v3d_clean_caches(): what the texture units wrote (a compute or image-store job) is in memory after it. */
static void
cachesClean(void)
{
	wr(gCore, CORE_L2TCACTL, CORE_L2TCACTL_TMUWCF);
	(void) waitFor(gCore, CORE_L2TCACTL, CORE_L2TCACTL_TMUWCF, 0, 100);
	wr(gCore, CORE_L2TCACTL, CORE_L2TCACTL_L2TFLS | CORE_L2TCACTL_FLM_CLEAN);
	(void) waitFor(gCore, CORE_L2TCACTL, CORE_L2TCACTL_L2TFLS, 0, 100);
}

/*
 * Until the binner (list 0) or the renderer (1) is done. The binner that wants more memory gets it, in buffers that
 * are kept (`more`) until the renderer has read what the binner wrote there. False: it stopped, and the V3D was reset.
 */
static unsigned
timeBucket(uint64_t us)
{
	return us < 100 ? 0 : us < 250 ? 1 : us < 500 ? 2 : us < 1000 ? 3 : us < 2000 ? 4 : us < 4000 ? 5 : us < 8000 ? 6 : 7;
}

static bool
listWait(unsigned list, V3DBuffer ** more)
{
	const uint32_t done = list == 0 ? CORE_INT_FLDONE : CORE_INT_FRDONE;
	uint64_t moved = microseconds();
	uint32_t at = rd(gCore, CLE_CT0CA + 4 * list), returnAt = rd(gCore, CLE_CT0RA + 4 * list);

	for (unsigned turn = 0;; turn++) {
		uint32_t status = rd(gCore, CORE_INT_STS) & CORE_INTS;
		if (status != 0) {
			wr(gCore, CORE_INT_CLR, status);
		}
		if ((status & CORE_INT_OUTOMEM) && more != NULL) {
			V3DBuffer * b = bufferMake(V3D_OVERFLOW, true);
			gStat.outOfMemory++;
			if (b != NULL) {
				b->next = *more;
				*more = b;
				wr(gCore, PTB_BPOA, b->at);
				wr(gCore, PTB_BPOS, b->size);
			}
		}
		if (status & CORE_INT_GMPV) {
			static uint32_t told;
			if (told++ < 4) {
				hakios_tl("v3d: memory protection violation (core status %x)\n", status);
			}
		}
		hubErrors();
		if (status & done) {
			if (turn <= 10) {
				gStat.endSpinning++;
			} else if (gLastWakeByInterrupt) {
				gStat.endByInterrupt++;
			} else {
				gStat.endByTime++;
			}
			return true;
		}
		uint64_t now = microseconds();
		if (now - moved > V3D_STALL_US) {
			uint32_t atNow = rd(gCore, CLE_CT0CA + 4 * list), returnNow = rd(gCore, CLE_CT0RA + 4 * list);
			if (atNow == at && returnNow == returnAt) {
				reset(list == 0 ? "the binner has stopped" : "the renderer has stopped");
				return false;
			}
			at = atNow;
			returnAt = returnNow;
			moved = now;
		}
		if (turn < 10) {
			IODelay(5);             /* (a small job is over before a wait would begin) */
		} else {
			interruptWait();
		}
	}
}

/* Linux's v3d_bin_job_run() and v3d_render_job_run(). */
static bool
runLists(V3DJob * job)
{
	const struct drm_v3d_submit_cl & cl = job->cl;
	V3DBuffer * more = NULL;
	bool ok = true;
	uint64_t began = microseconds();

	if (cl.bcl_start != cl.bcl_end) {
		wr(gCore, PTB_BPOS, 0);
		cachesInvalidate();
		if (cl.qma != 0) {
			wr(gCore, CLE_CT0QMA, cl.qma);
			wr(gCore, CLE_CT0QMS, cl.qms);
		}
		if (cl.qts != 0) {
			wr(gCore, CLE_CT0QTS, CLE_CT0QTS_ENABLE | cl.qts);
		}
		wr(gCore, CLE_CT0QBA, cl.bcl_start);
		wr(gCore, CLE_CT0QEA, cl.bcl_end);
		ok = listWait(0, &more);
		gStat.binBy[timeBucket(microseconds() - began)]++;
		gStat.binUs += microseconds() - began;
		began = microseconds();
	}
	if (ok) {
		cachesInvalidate();
		wr(gCore, CLE_CT1QBA, cl.rcl_start);
		wr(gCore, CLE_CT1QEA, cl.rcl_end);
		ok = listWait(1, NULL);
		const uint64_t us = microseconds() - began;
		const uint32_t bytes = cl.rcl_end - cl.rcl_start;
		const uint32_t k = cl.pad & 0xfffff;
		const unsigned size = !(cl.pad & (1u << 23)) ? 5 : k < 16 ? 0 : k < 64 ? 1 : k < 256 ? 2 : k < 1024 ? 3 : 4;
		if ((cl.pad & (1u << 23)) && (cl.pad & (1u << 20))) {
			gStat.renderLoads++;
			gStat.renderLoadsUs += us;
		}
		gStat.renderPixelsK += (cl.pad & (1u << 23)) ? k : 0;
		gStat.renderBy[timeBucket(us)]++;
		gStat.renderUs += us;
		gStat.renderBySize[size]++;
		gStat.renderUsBySize[size] += us;
		for (unsigned i = 0; i < 6; i++) {
			if (gStat.renderByPid[i].pid == job->pid || gStat.renderByPid[i].lists == 0 || i == 5) {
				gStat.renderByPid[i].pid = job->pid;
				gStat.renderByPid[i].lists++;
				gStat.renderByPid[i].us += us;
				break;
			}
		}
		if (us > gStat.renderMostUs) {
			gStat.renderMostUs = us;
			gStat.renderMostBytes = cl.pad;
			gStat.renderMostPid = job->pid;
		}
	}
	if (ok && (cl.flags & DRM_V3D_SUBMIT_CL_FLUSH_CACHE)) {
		cachesClean();
	}
	gStat.lists++;
	buffersFree(more);
	return ok;
}

/* Linux's v3d_tfu_job_run(). */
static bool
runTFU(V3DJob * job)
{
	const struct drm_v3d_submit_tfu & t = job->tfu;
	uint64_t began = microseconds();

	wr(gHub, HUB_INT_CLR, HUB_INT_TFUC | HUB_INT_TFUF);
	wr(gHub, TFU_IIA, t.iia);
	wr(gHub, TFU_IIS, t.iis);
	wr(gHub, TFU_ICA, t.ica);
	wr(gHub, TFU_IUA, t.iua);
	wr(gHub, TFU_IOA, t.ioa);
	wr(gHub, TFU_IOS, t.ios);
	wr(gHub, TFU_COEF0, t.coef[0]);
	if (t.coef[0] & TFU_COEF0_USECOEF) {
		wr(gHub, TFU_COEF1, t.coef[1]);
		wr(gHub, TFU_COEF2, t.coef[2]);
		wr(gHub, TFU_COEF3, t.coef[3]);
	}
	wr(gHub, TFU_ICFG, t.icfg | TFU_ICFG_IOC);      /* (starts it) */
	gStat.tfus++;
	for (unsigned turn = 0;; turn++) {
		uint32_t status = rd(gHub, HUB_INT_STS) & (HUB_INT_TFUC | HUB_INT_TFUF);
		if (status != 0) {
			wr(gHub, HUB_INT_CLR, status);
		}
		hubErrors();
		if (status & HUB_INT_TFUC) {
			gStat.tfuUs += microseconds() - began;
			return true;
		}
		if (microseconds() - began > V3D_STALL_US) {
			reset("the TFU has stopped");
			return false;
		}
		if (turn < 10) {
			IODelay(5);
		} else {
			interruptWait();
		}
	}
}

/* With gLock: into the queue. Its number is what its end is waited for by. */
static uint64_t
jobQueue(V3DJob * job)
{
	job->number = ++gQueued;
	job->next = NULL;
	job->queuedAt = microseconds();
	job->queueWasEmpty = gFirst == NULL;
	if (gLast != NULL) {
		gLast->next = job;
	} else {
		gFirst = job;
	}
	gLast = job;
	for (uint32_t i = 0; i < job->bufferCount; i++) {
		job->buffers[i]->references++;
		job->buffers[i]->job = job->number;
		if (job->buffers[i]->surface != NULL) {
			/* (what a lock of the surface, and the display, wait for: MiniIOSurfaceDrawn) */
			job->buffers[i]->surface->drawn = (uint32_t) job->number != 0 ? (uint32_t) job->number : 1;
			gStat.surfaceJobs++;
		}
	}
	IOLockWakeup(gLock, &gFirst, true);
	return job->number;
}

/* With gLock: until that job is over, for so many nanoseconds at most. False: it is not over. */
static bool
jobWait(uint64_t number, uint64_t nanoseconds)
{
	uint64_t interval;
	if (number <= gDone) {
		return true;
	}
	if (nanoseconds == 0) {
		return false;
	}
	nanoseconds_to_absolutetime(MIN(nanoseconds, 3600ULL * NSEC_PER_SEC), &interval);
	const uint64_t deadline = mach_absolute_time() + interval;
	while (number > gDone) {
		if (IOLockSleepDeadline(gLock, &gDone, deadline, THREAD_UNINT) == THREAD_TIMED_OUT) {
			break;
		}
	}
	return number <= gDone;
}

static void
jobFree(V3DJob * job)
{
	if (job->buffers != NULL) {
		IODelete(job->buffers, V3DBuffer *, job->bufferCount);
	}
	IODelete(job, V3DJob, 1);
}

/* What the thread has been doing since this was last told, if anything (boot-arg v3d_quiet=1: not told). */
static void
jobsTell(void)
{
	static uint64_t told, lists, tfus, binUs, renderUs, tfuUs;
	static uint32_t quiet = ~0U;
	if (quiet == ~0U) {
		quiet = 0;
		(void) PE_parse_boot_argn("v3d_quiet", &quiet, sizeof(quiet));
		told = microseconds();
	}
	if (gPool != NULL) {
		poolTrim(false);
	}
	if (quiet || !gReady || microseconds() - told < 10 * USEC_PER_SEC) {
		return;
	}
	if (gStat.lists != lists || gStat.tfus != tfus) {
		hakios_tl("v3d: %llu s: %llu lists (bin %llu ms, render %llu ms), %llu TFU (%llu ms); failed %llu, resets %llu, "
		    "binner memory %llu, MMU %llu; woken %llu by interrupt, %llu by time; %u buffers, %llu MB\n",
		    (microseconds() - told) / USEC_PER_SEC, gStat.lists - lists, (gStat.binUs - binUs) / 1000,
		    (gStat.renderUs - renderUs) / 1000, gStat.tfus - tfus, (gStat.tfuUs - tfuUs) / 1000, gStat.failed, gStat.resets,
		    gStat.outOfMemory, gStat.violations, gStat.byInterrupt, gStat.byTime, gStat.buffers, gStat.bufferBytes >> 20);
		hakios_tl("v3d: lists by time (< 100 us, 250, 500, 1000, 2000, 4000, 8000, more): bin %llu %llu %llu %llu %llu %llu %llu %llu; "
		    "render %llu %llu %llu %llu %llu %llu %llu %llu; ends seen spinning %llu, woken by the interrupt %llu, by time %llu\n",
		    gStat.binBy[0], gStat.binBy[1], gStat.binBy[2], gStat.binBy[3], gStat.binBy[4], gStat.binBy[5], gStat.binBy[6],
		    gStat.binBy[7], gStat.renderBy[0], gStat.renderBy[1], gStat.renderBy[2], gStat.renderBy[3], gStat.renderBy[4],
		    gStat.renderBy[5], gStat.renderBy[6], gStat.renderBy[7], gStat.endSpinning, gStat.endByInterrupt, gStat.endByTime);
		bzero(gStat.binBy, sizeof(gStat.binBy));
		bzero(gStat.renderBy, sizeof(gStat.renderBy));
		{
			char line[400], name[24];
			int used = snprintf(line, sizeof(line), "v3d: render lists by their pixels (< 16 K, 64 K, 256 K, 1 M, more, not "
			    "said): %llu (%llu ms) %llu (%llu) %llu (%llu) %llu (%llu) %llu (%llu) %llu (%llu); %llu M pixels; %llu loaded "
			    "what was there (%llu ms)\n",
			    gStat.renderBySize[0], gStat.renderUsBySize[0] / 1000, gStat.renderBySize[1], gStat.renderUsBySize[1] / 1000,
			    gStat.renderBySize[2], gStat.renderUsBySize[2] / 1000, gStat.renderBySize[3], gStat.renderUsBySize[3] / 1000,
			    gStat.renderBySize[4], gStat.renderUsBySize[4] / 1000, gStat.renderBySize[5], gStat.renderUsBySize[5] / 1000,
			    gStat.renderPixelsK >> 10, gStat.renderLoads, gStat.renderLoadsUs / 1000);
			hakios_tl("%s", line);
			used = snprintf(line, sizeof(line), "v3d: render lists by program:");
			for (unsigned i = 0; i < 6 && gStat.renderByPid[i].lists != 0 && used < (int) sizeof(line) - 60; i++) {
				name[0] = 0;
				proc_name(gStat.renderByPid[i].pid, name, sizeof(name));
				used += snprintf(line + used, sizeof(line) - used, " %s[%d] %llu (%llu ms)", name, gStat.renderByPid[i].pid,
				    gStat.renderByPid[i].lists, gStat.renderByPid[i].us / 1000);
			}
			hakios_tl("%s; the longest %llu us (%u K pixels, flags %x, pid %d)\n", line, gStat.renderMostUs,
			    gStat.renderMostBytes & 0xfffff, gStat.renderMostBytes >> 20, gStat.renderMostPid);
			bzero(gStat.renderBySize, sizeof(gStat.renderBySize));
			bzero(gStat.renderUsBySize, sizeof(gStat.renderUsBySize));
			bzero(gStat.renderByPid, sizeof(gStat.renderByPid));
			gStat.renderLoads = gStat.renderLoadsUs = gStat.renderPixelsK = 0;
			gStat.renderMostUs = 0;
		}
		gStat.endSpinning = gStat.endByInterrupt = gStat.endByTime = 0;		if (gStat.submits != 0) {
			hakios_tl("v3d: %llu jobs handed in, %llu us each in the kernel (%llu at most); %llu came to an idle V3D and began "
			    "%llu us later (%llu at most)\n", gStat.submits, gStat.submitUs / gStat.submits, gStat.submitMostUs,
			    gStat.idleStarts, gStat.idleStarts != 0 ? gStat.idleLagUs / gStat.idleStarts : 0, gStat.idleLagMostUs);
			gStat.submits = gStat.submitUs = gStat.submitMostUs = gStat.idleStarts = gStat.idleLagUs = gStat.idleLagMostUs = 0;
		}
		if (gStat.surfaces != 0 || gStat.surfacesRefused != 0) {
			hakios_tl("v3d: surfaces: %llu made buffers, %llu refused; %llu times named by a job; %llu jobs named one on the screen\n",
			    gStat.surfaces, gStat.surfacesRefused, gStat.surfaceJobs, gStat.shownWaits);
		}
		if (gStat.made != 0 || gStat.reused != 0) {
			hakios_tl("v3d: %llu buffers made since, %llu KB, in %llu us (%llu each, %llu at most; pages %llu, kernel mapping "
			    "%llu, cache flush %llu, V3D page table and lock %llu); %llu taken from the pool instead, in %llu us (%llu zeroed: another task's); %u in it "
			    "now, %llu KB; %llu pushed out of it for room; lock %llu us, page tables %llu us, V3D TLB flushes %llu us\n", gStat.made, gStat.madeBytes >> 10, gStat.madeUs,
			    gStat.made != 0 ? gStat.madeUs / gStat.made : 0, gStat.madeMostUs, gStat.madeWireUs, gStat.madeMapUs,
			    gStat.madeFlushUs, gStat.madeMMUUs, gStat.reused, gStat.reusedUs, gStat.reusedZeroed, gStat.pooled, gStat.pooledBytes >> 10,
			    gStat.poolEvicted, gStat.madeLockUs, gStat.mmuFillUs, gStat.mmuFlushUs);
			gStat.madeLockUs = gStat.mmuFillUs = gStat.mmuFlushUs = 0;
			gStat.made = gStat.madeBytes = gStat.madeUs = gStat.madeMostUs = gStat.reused = gStat.reusedUs = gStat.reusedZeroed = 0;
			gStat.madeWireUs = gStat.madeMapUs = gStat.madeFlushUs = gStat.madeMMUUs = 0;
			if (gStat.zeroChecked != 0) {
				hakios_tl("v3d: zero check: %llu new buffers looked at, %llu not all zeroes\n", gStat.zeroChecked, gStat.notZero);
			}
		}
	}
	lists = gStat.lists;
	tfus = gStat.tfus;
	binUs = gStat.binUs;
	renderUs = gStat.renderUs;
	tfuUs = gStat.tfuUs;
	told = microseconds();
}

static bool
shownSubmit(void)
{
	static int on = -1;
	if (on < 0) {
		int v = 0;
		(void) PE_parse_boot_argn("v3d_shownsubmit", &v, sizeof(v));
		on = v != 0;
	}
	return on;
}

/*
 * Without gLock: a surface among the job's buffers that the display's driver is showing or copying to the screen
 * right now (MiniIOSurface's shownReading). Waited for (20 ms at most, so that what is on the screen is one frame and
 * not rows of two) only with the boot-arg v3d_shownwait=1; counted either way.
 *
 * Why not by default: the only such jobs are libtvpi's copies of a frame into the display surface (copy_iosurface by
 * the GPU), into the one on the screen when CoreAnimation reuses it before the flip to the other has been taken, and
 * the V3D does its jobs in order, so every job behind the one waiting waited with it, the next frames' drawing too. On
 * the Pi: 106 jobs held in 19 s, swaps 95 ms (172 at most) behind their GPU work, 4-11 frames a second while scrolling
 * with the V3D a fifth busy. In QEMU each of these jobs waited for the surface to leave the screen, the longest 210 ms.
 * The CPU's copy before it did not wait either: at worst a frame is seen one refresh early, in part.
 */
static bool
shownWaitOn(void)
{
	static int on = -1;
	if (on < 0) {
		int v = 0;
		(void) PE_parse_boot_argn("v3d_shownwait", &v, sizeof(v));
		on = v != 0;
	}
	return on;
}

static void
shownWait(V3DJob * job)
{
	for (uint32_t waited = 0; waited < 200; waited++) {
		bool reading = false;
		for (uint32_t i = 0; i < job->bufferCount && !reading; i++) {
			V3DBuffer * b = job->buffers[i];
			reading = b != NULL && b->surface != NULL && b->surface->shownReading != 0;
		}
		if (!reading) {
			return;
		}
		if (waited == 0) {
			IOLockLock(gLock);
			gStat.shownWaits++;
			IOLockUnlock(gLock);
			if (!shownWaitOn()) {
				return;
			}
		}
		delay_for_interval(100, NSEC_PER_USEC);
		hakios_display_poll_settle();
	}
}

/* The one thread that gives the V3D its jobs, in the order they came. */
static void
jobs(void *, wait_result_t)
{
	for (;;) {
		IOLockLock(gLock);
		while (gFirst == NULL) {
			uint64_t tenSeconds;
			nanoseconds_to_absolutetime(10ULL * NSEC_PER_SEC, &tenSeconds);
			if (IOLockSleepDeadline(gLock, &gFirst, mach_absolute_time() + tenSeconds, THREAD_UNINT) == THREAD_TIMED_OUT) {
				IOLockUnlock(gLock);
				jobsTell();
				IOLockLock(gLock);
			}
		}
		V3DJob * job = gFirst;
		if (job->queueWasEmpty) {
			const uint64_t lag = microseconds() - job->queuedAt;
			gStat.idleStarts++;
			gStat.idleLagUs += lag;
			gStat.idleLagMostUs = lag > gStat.idleLagMostUs ? lag : gStat.idleLagMostUs;
		}
		IOLockUnlock(gLock);

		if (!shownSubmit()) {
			shownWait(job);
		}
		bool ok = !gDead && (job->forTFU ? runTFU(job) : runLists(job));

		V3DBuffer * gone = NULL;
		IOLockLock(gLock);
		gFirst = job->next;
		if (gFirst == NULL) {
			gLast = NULL;
		}
		gDone = job->number;
		if (gDoneShared != NULL) {
			__atomic_store_n(gDoneShared, gDone, __ATOMIC_RELEASE);
		}
		gStat.failed += !ok;
		for (uint32_t i = 0; i < job->bufferCount; i++) {
			bufferDrop(job->buffers[i], &gone);
		}
		IOLockWakeup(gLock, &gDone, false);
		IOLockUnlock(gLock);
		buffersFree(gone);
		jobFree(job);

		jobsTell();
	}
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

/*
 * The test at the start: a width x height image in rows, through the TFU into UIF, and back out pixel by pixel. The
 * buffers and the job are what a program's are.
 */
static bool
tfuCopy(uint32_t width, uint32_t height)
{
	uint32_t padded = ((height + 7) & ~7U) + uifPadding(height) * 8, alignedWidth = (width + 31) & ~31U;
	bool exclusiveOr = (padded / 8) % 32 == 0;
	uint32_t sourceSize = width * height * 4, imageSize = alignedWidth * padded * 4, guard = 0x4000;
	bool ok = false;

	V3DBuffer * source = bufferMake(sourceSize, true);
	V3DBuffer * destination = bufferMake(imageSize + guard, gBreak != 2);
	IOMemoryMap * sourceMap = source != NULL ? source->memory->map(kIOMapAnywhere) : NULL;
	IOMemoryMap * destinationMap = destination != NULL ? destination->memory->map(kIOMapAnywhere) : NULL;
	V3DJob * job = IONewZero(V3DJob, 1);
	if (job != NULL) {
		job->buffers = IONew(V3DBuffer *, 2);
	}
	if (sourceMap == NULL || destinationMap == NULL || job == NULL || job->buffers == NULL) {
		hakios_tl("v3d: TFU %ux%u: no memory (%u and %u KB: %p %p, mapped %p %p)\n", width, height, sourceSize >> 10,
		    (imageSize + guard) >> 10, source, destination, sourceMap, destinationMap);
		OSSafeReleaseNULL(sourceMap);
		OSSafeReleaseNULL(destinationMap);
		if (source != NULL) {
			source->next = destination;
			buffersFree(source);
		} else {
			buffersFree(destination);
		}
		if (job != NULL) {
			job->bufferCount = 2;
			jobFree(job);
		}
		return false;
	}
	uint32_t * from = (uint32_t *) sourceMap->getVirtualAddress(), * to = (uint32_t *) destinationMap->getVirtualAddress();
	for (uint32_t y = 0; y < height; y++) {
		for (uint32_t x = 0; x < width; x++) {
			from[y * width + x] = pixelAt(x, y);
		}
	}
	for (uint32_t i = 0; i < (imageSize + guard) / 4; i++) {
		to[i] = 0xdeadbeefU;
	}
	__asm__ volatile ("dsb sy" ::: "memory");

	hakios_tl("v3d: TFU %ux%u: rows at V3D %#x (pages from %#llx) into UIF%s at %#x (pages from %#llx), %u rows with padding; TFU_CS %08x\n",
	    width, height, source->at, source->memory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone), exclusiveOr ? " XOR" : "",
	    destination->at, destination->memory->getPhysicalSegment(0, NULL, kIOMemoryMapperNone), padded, rd(gHub, TFU_CS));
	job->forTFU = true;
	job->bufferCount = 2;
	job->buffers[0] = destination;
	job->buffers[1] = source;
	job->tfu.iia = source->at;
	job->tfu.iis = width;                           /* the rows' stride, in pixels */
	job->tfu.ioa = destination->at | ((exclusiveOr ? TFU_IOA_FORMAT_UIF_XOR : TFU_IOA_FORMAT_UIF_NO_XOR) << TFU_IOA_FORMAT_SHIFT);
	job->tfu.ios = (height << 16) | width;
	job->tfu.icfg = (TFU_ICFG_FORMAT_RASTER << TFU_ICFG_FORMAT_SHIFT) | (TEXTURE_RGBA8 << TFU_ICFG_TTYPE_SHIFT) |
	    (uifPadding(height) << TFU_ICFG_OPAD_SHIFT);
	gStat.violationStatus = 0;
	const uint64_t resets = gStat.resets, failed = gStat.failed, tfuUs = gStat.tfuUs, byInterrupt = gStat.byInterrupt, byTime = gStat.byTime;
	uint64_t start = microseconds();
	IOLockLock(gLock);
	bool done = jobWait(jobQueue(job), 5 * NSEC_PER_SEC);
	IOLockUnlock(gLock);
	uint64_t took = microseconds() - start;
	done = done && gStat.failed == failed;
	hakios_tl("v3d: TFU %ux%u: %s after %llu us (the TFU's part %llu us; woken %llu times by interrupt, %llu by time); "
	    "MMU complaint %x at %x, %llu reset(s)\n", width, height, done ? "complete" : "NOT complete", took, gStat.tfuUs - tfuUs,
	    gStat.byInterrupt - byInterrupt, gStat.byTime - byTime, gStat.violationStatus, gStat.violationStatus ? gStat.violationAt : 0,
	    gStat.resets - resets);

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
	for (uint32_t i = imageSize / 4; i < (imageSize + guard) / 4; i++) {
		guarded = guarded && to[i] == 0xdeadbeefU;
	}
	ok = done && wrong == 0 && guarded && gStat.violationStatus == 0;
	hakios_tl("v3d: TFU %ux%u: %u of %u pixels where UIF has them%s; %s\n", width, height, right, width * height,
	    guarded ? "" : "; WROTE PAST THE IMAGE", ok ? "ok" : "FAILED");
	if (wrong != 0) {
		hakios_tl("v3d: TFU %ux%u: %u wrong (%u never written), the first at %u,%u: %08x for %08x; the image starts %08x %08x %08x %08x, "
		    "word 16 %08x, 64 %08x, 256 %08x\n", width, height, wrong, untouched, firstX, firstY, firstValue, pixelAt(firstX, firstY),
		    to[0], to[1], to[2], to[3], to[16], to[64], to[256]);
	}
	if (ok && gStat.tfuUs != tfuUs) {
		hakios_tl("v3d: TFU %ux%u: %llu megapixels a second\n", width, height, (uint64_t) width * height / (gStat.tfuUs - tfuUs));
	}
	sourceMap->release();
	destinationMap->release();
	/* (the job is over, or the thread still has it: the buffers go when both have let go of them) */
	V3DBuffer * gone = NULL;
	IOLockLock(gLock);
	bufferDrop(source, &gone);
	bufferDrop(destination, &gone);
	IOLockUnlock(gLock);
	buffersFree(gone);
	return ok;
}

class MiniV3D : public IOService
{
	OSDeclareDefaultStructors(MiniV3D);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(MiniV3D, IOService);

bool
MiniV3D::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "MiniV3DUserClient");
	setName("MiniV3D");
	registerService();
	return true;
}

/* A program's connection: its buffers and its syncobjs, by handle (the place in the table, and one). */
class MiniV3DUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(MiniV3DUserClient);

	V3DBuffer ** fBuffers;
	uint64_t * fSyncs;              /* the job to wait for, and one; 0: no such syncobj */
	uint32_t fBufferRoom, fBufferNext, fSyncRoom;
	bool fClosed;

	V3DBuffer * buffer(uint32_t handle);
	uint64_t * sync(uint32_t handle);
	IOReturn bufferHandle(V3DBuffer * b, uint32_t * handle);
	IOReturn bufferNew(struct drm_v3d_create_bo * request);
	IOReturn surfaceOpen(struct tvpi_v3d_surface * request);
	IOReturn bufferClose(uint32_t handle);
	IOReturn syncNew(uint32_t * handle);
	IOReturn submit(V3DJob * job, const uint32_t * handles, uint32_t count, uint32_t outSync, uint64_t * number);
	IOReturn submitLists(struct drm_v3d_submit_cl * request);
	IOReturn submitTFU(struct drm_v3d_submit_tfu * request, size_t size);
	IOReturn syncWait(struct drm_syncobj_wait * request);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual void free(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientMemoryForType(UInt32 type, IOOptionBits * options, IOMemoryDescriptor ** memory) APPLE_KEXT_OVERRIDE;
	virtual IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments * args,
	    IOExternalMethodDispatch * dispatch, OSObject * target, void * reference) APPLE_KEXT_OVERRIDE;
	virtual IOExternalTrap * getTargetAndTrapForIndex(IOService ** target, UInt32 index) APPLE_KEXT_OVERRIDE;
	IOReturn trapCall(void * selector, void * data, void * size, void *, void *, void *);
};

OSDefineMetaClassAndStructors(MiniV3DUserClient, IOUserClient);

bool
MiniV3DUserClient::start(IOService * provider)
{
	return gReady && IOUserClient::start(provider);
}

/* With gLock. */
V3DBuffer *
MiniV3DUserClient::buffer(uint32_t handle)
{
	return handle != 0 && handle <= fBufferRoom ? fBuffers[handle - 1] : NULL;
}

uint64_t *
MiniV3DUserClient::sync(uint32_t handle)
{
	return handle != 0 && handle <= fSyncRoom && fSyncs[handle - 1] != 0 ? &fSyncs[handle - 1] : NULL;
}

/* A handle of this program's for the buffer (its one reference becomes the handle's), or the buffer is let go. */
IOReturn
MiniV3DUserClient::bufferHandle(V3DBuffer * b, uint32_t * handle)
{
	V3DBuffer * gone = NULL;
	uint32_t slot;

	IOLockLock(gLock);
	for (slot = fBufferNext; slot < fBufferRoom && fBuffers[slot] != NULL; slot++) {
	}
	if (slot >= fBufferRoom) {
		for (slot = 0; slot < fBufferRoom && fBuffers[slot] != NULL; slot++) {
		}
	}
	if (slot >= fBufferRoom && fBufferRoom < (1U << 16) && !fClosed) {
		uint32_t room = fBufferRoom != 0 ? fBufferRoom * 2 : 256;
		V3DBuffer ** more = IONewZero(V3DBuffer *, room);
		if (more != NULL) {
			if (fBuffers != NULL) {
				bcopy(fBuffers, more, fBufferRoom * sizeof(*more));
				IODelete(fBuffers, V3DBuffer *, fBufferRoom);
			}
			slot = fBufferRoom;
			fBuffers = more;
			fBufferRoom = room;
		}
	}
	if (slot < fBufferRoom && !fClosed) {
		fBuffers[slot] = b;
		fBufferNext = slot + 1;
		*handle = slot + 1;
		b = NULL;
	} else {
		bufferDrop(b, &gone);
	}
	IOLockUnlock(gLock);
	buffersFree(gone);
	return b == NULL ? kIOReturnSuccess : kIOReturnNoMemory;
}

IOReturn
MiniV3DUserClient::bufferNew(struct drm_v3d_create_bo * request)
{
	V3DBuffer * b = request->flags == 0 ? bufferMake(request->size, true) : NULL;

	if (b == NULL) {
		return request->flags == 0 && request->size != 0 ? kIOReturnNoMemory : kIOReturnBadArgument;
	}
	request->offset = b->at;
	return bufferHandle(b, &request->handle);
}

IOReturn
MiniV3DUserClient::surfaceOpen(struct tvpi_v3d_surface * request)
{
	V3DBuffer * b = bufferOfSurface(request->surface, request);

	return b != NULL ? bufferHandle(b, &request->handle) : kIOReturnUnsupported;
}

IOReturn
MiniV3DUserClient::bufferClose(uint32_t handle)
{
	V3DBuffer * gone = NULL;

	IOLockLock(gLock);
	V3DBuffer * b = buffer(handle);
	if (b != NULL) {
		fBuffers[handle - 1] = NULL;
		fBufferNext = MIN(fBufferNext, handle - 1);
		bufferDrop(b, &gone);
	}
	IOLockUnlock(gLock);
	buffersFree(gone);
	return b != NULL ? kIOReturnSuccess : kIOReturnBadArgument;
}

IOReturn
MiniV3DUserClient::syncNew(uint32_t * handle)
{
	uint32_t slot;
	IOReturn ret = kIOReturnNoMemory;

	IOLockLock(gLock);
	for (slot = 0; slot < fSyncRoom && fSyncs[slot] != 0; slot++) {
	}
	if (slot >= fSyncRoom && fSyncRoom < (1U << 16)) {
		uint32_t room = fSyncRoom != 0 ? fSyncRoom * 2 : 64;
		uint64_t * more = IONewZero(uint64_t, room);
		if (more != NULL) {
			if (fSyncs != NULL) {
				bcopy(fSyncs, more, fSyncRoom * sizeof(*more));
				IODelete(fSyncs, uint64_t, fSyncRoom);
			}
			fSyncs = more;
			fSyncRoom = room;
		}
	}
	if (slot < fSyncRoom && !fClosed) {
		fSyncs[slot] = 1;
		*handle = slot + 1;
		ret = kIOReturnSuccess;
	}
	IOLockUnlock(gLock);
	return ret;
}

/* The job (the caller's no more) with the buffers of these handles, into the queue. */
IOReturn
MiniV3DUserClient::submit(V3DJob * job, const uint32_t * handles, uint32_t count, uint32_t outSync, uint64_t * number)
{
	IOReturn ret = kIOReturnSuccess;
	const uint64_t began = microseconds();

	job->buffers = count != 0 ? IONew(V3DBuffer *, count) : NULL;
	job->bufferCount = count;
	job->pid = proc_selfpid();
	if (count != 0 && job->buffers == NULL) {
		job->bufferCount = 0;
		jobFree(job);
		return kIOReturnNoMemory;
	}
	IOLockLock(gLock);
	/*
	 * (boot-arg v3d_shownsubmit=1, as before: here, in the program's thread. Otherwise the job thread waits for that,
	 * before the job begins (shownWait()), and the program goes on with its next frame.)
	 */
	for (uint32_t waited = 0; waited < 200 && shownSubmit(); waited++) {
		bool reading = false;
		for (uint32_t i = 0; i < count && !reading; i++) {
			V3DBuffer * b = buffer(handles[i]);
			reading = b != NULL && b->surface != NULL && b->surface->shownReading != 0;
		}
		if (!reading) {
			break;
		}
		gStat.shownWaits += waited == 0;
		IOLockUnlock(gLock);
		delay_for_interval(100, NSEC_PER_USEC);
		hakios_display_poll_settle();
		IOLockLock(gLock);
	}
	for (uint32_t i = 0; i < count && ret == kIOReturnSuccess; i++) {
		job->buffers[i] = buffer(handles[i]);
		if (job->buffers[i] == NULL) {
			ret = kIOReturnBadArgument;
		}
	}
	if (outSync != 0 && sync(outSync) == NULL) {
		ret = kIOReturnBadArgument;
	}
	if (fClosed) {
		ret = kIOReturnNotOpen;
	}
	if (ret == kIOReturnSuccess) {
		*number = jobQueue(job);
		if (outSync != 0) {
			*sync(outSync) = *number + 1;
		}
	}
	const uint64_t took = microseconds() - began;
	gStat.submits++;
	gStat.submitUs += took;
	gStat.submitMostUs = took > gStat.submitMostUs ? took : gStat.submitMostUs;
	IOLockUnlock(gLock);
	if (ret != kIOReturnSuccess) {
		jobFree(job);
	}
	return ret;
}

/*
 * A job of control lists. What it must wait for (in_sync) has come before it, and is over before it: there is one
 * queue. The lists are not looked at: the V3D reads them, and everything else, through its MMU.
 */
IOReturn
MiniV3DUserClient::submitLists(struct drm_v3d_submit_cl * request)
{
	enum { kMost = 8192 };
	uint32_t count = request->bo_handle_count;
	uint32_t * handles;
	V3DJob * job;
	IOReturn ret;

	if (count > kMost || (request->flags & ~DRM_V3D_SUBMIT_CL_FLUSH_CACHE) != 0) {
		return kIOReturnBadArgument;
	}
	handles = count != 0 ? IONew(uint32_t, count) : NULL;
	job = IONewZero(V3DJob, 1);
	if ((count != 0 && handles == NULL) || job == NULL) {
		ret = kIOReturnNoMemory;
	} else if (count != 0 && copyin((user_addr_t) request->bo_handles, handles, count * sizeof(*handles)) != 0) {
		ret = kIOReturnBadArgument;
	} else {
		uint64_t number = 0;
		job->cl = *request;
		ret = submit(job, handles, count, request->out_sync, &number);
		job = NULL;
		request->pad = (uint32_t) number;
	}
	if (job != NULL) {
		jobFree(job);
	}
	if (handles != NULL) {
		IODelete(handles, uint32_t, count);
	}
	return ret;
}

IOReturn
MiniV3DUserClient::submitTFU(struct drm_v3d_submit_tfu * request, size_t size)
{
	uint32_t handles[4], count = 0;
	V3DJob * job;

	if (request->flags != 0) {
		return kIOReturnBadArgument;
	}
	for (unsigned i = 0; i < 4; i++) {
		if (request->bo_handles[i] != 0) {
			handles[count++] = request->bo_handles[i];
		}
	}
	job = IONewZero(V3DJob, 1);
	if (job == NULL) {
		return kIOReturnNoMemory;
	}
	job->forTFU = true;
	job->tfu = *request;
	uint64_t number = 0;
	IOReturn ret = submit(job, handles, count, request->out_sync, &number);
	if (size >= sizeof(*request)) {
		request->v71.pad = (uint32_t) number;
	}
	return ret;
}

/* Until all of some syncobjs' jobs are over (or the first of them, which is the earliest). */
IOReturn
MiniV3DUserClient::syncWait(struct drm_syncobj_wait * request)
{
	enum { kMost = 32 };
	uint32_t handles[kMost];
	uint64_t number = 0;
	IOReturn ret = kIOReturnSuccess;

	if (request->count_handles == 0 || request->count_handles > kMost ||
	    copyin((user_addr_t) request->handles, handles, request->count_handles * sizeof(handles[0])) != 0) {
		return kIOReturnBadArgument;
	}
	IOLockLock(gLock);
	for (uint32_t i = 0; i < request->count_handles && ret == kIOReturnSuccess; i++) {
		uint64_t * s = sync(handles[i]);
		if (s == NULL) {
			ret = kIOReturnBadArgument;
		} else if (i == 0 || ((request->flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL) ? *s - 1 > number : *s - 1 < number)) {
			number = *s - 1;
			request->first_signaled = i;
		}
	}
	if (ret == kIOReturnSuccess && !jobWait(number, request->timeout_nsec > 0 ? (uint64_t) request->timeout_nsec : 0)) {
		ret = kIOReturnTimeout;
	}
	IOLockUnlock(gLock);
	return ret;
}

IOReturn
MiniV3DUserClient::clientMemoryForType(UInt32 type, IOOptionBits * options, IOMemoryDescriptor ** memory)
{
	IOReturn ret = kIOReturnBadArgument;

	if (type == TVPI_V3D_DONE_PAGE) {
		if (gDonePage == NULL || fClosed) {
			return kIOReturnUnsupported;
		}
		gDonePage->retain();
		*memory = gDonePage;
		*options = kIOMapReadOnly;
		return kIOReturnSuccess;
	}
	IOLockLock(gLock);
	V3DBuffer * b = fClosed ? NULL : buffer(type);
	if (b != NULL) {
		b->memory->retain();
		*memory = b->memory;
		*options = 0;
		ret = kIOReturnSuccess;
	}
	IOLockUnlock(gLock);
	return ret;
}

IOReturn
MiniV3DUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments * args, IOExternalMethodDispatch *, OSObject *, void *)
{
	union {
		struct drm_gem_close close;
		struct drm_v3d_submit_cl lists;
		struct drm_v3d_wait_bo wait;
		struct drm_v3d_create_bo create;
		struct drm_v3d_mmap_bo map;
		struct drm_v3d_get_param param;
		struct drm_v3d_get_bo_offset offset;
		struct drm_v3d_submit_tfu tfu;
		struct drm_syncobj_create syncCreate;
		struct drm_syncobj_destroy syncDestroy;
		struct drm_syncobj_wait syncWait;
		struct tvpi_v3d_sync sync;
		struct tvpi_v3d_surface surface;
	} r;
	const size_t size = args->structureInputSize;
	IOReturn ret = kIOReturnSuccess;
	V3DBuffer * b;
	uint64_t * s;

	if (args->structureInput == NULL || size > sizeof(r)) {
		return kIOReturnBadArgument;
	}
	if (fClosed) {
		return kIOReturnNotOpen;
	}
	bzero(&r, sizeof(r));
	bcopy(args->structureInput, &r, size);
#define NEEDS_BYTES(n)  if (size < (n)) { return kIOReturnBadArgument; }
#define NEEDS(what)     NEEDS_BYTES(sizeof(what))
	switch (selector) {
	case kCreateBO:
		NEEDS(r.create);
		ret = bufferNew(&r.create);
		break;
	case kGemClose:
		NEEDS(r.close);
		ret = bufferClose(r.close.handle);
		break;
	case kMmapBO:
		/* (Linux: where in the device's file to mmap() it. Here it is the client memory of the handle's type) */
		NEEDS(r.map);
		r.map.offset = r.map.handle;
		break;
	case kGetBOOffset:
		NEEDS(r.offset);
		IOLockLock(gLock);
		b = buffer(r.offset.handle);
		if (b != NULL) {
			r.offset.offset = b->at;
		} else {
			ret = kIOReturnBadArgument;
		}
		IOLockUnlock(gLock);
		break;
	case kWaitBO:
		NEEDS(r.wait);
		IOLockLock(gLock);
		b = buffer(r.wait.handle);
		if (b == NULL) {
			ret = kIOReturnBadArgument;
		} else if (!jobWait(b->job, r.wait.timeout_ns)) {
			ret = kIOReturnTimeout;
		}
		IOLockUnlock(gLock);
		break;
	case kSubmitCL:
		NEEDS(r.lists);
		ret = submitLists(&r.lists);
		break;
	case kSubmitTFU:
		NEEDS_BYTES(offsetof(struct drm_v3d_submit_tfu, extensions));
		ret = submitTFU(&r.tfu, size);
		break;
	case kGetParam:
		NEEDS(r.param);
		switch (r.param.param) {
		case kParamUIFCFG:              r.param.value = gIdent.uifcfg; break;
		case kParamHubIdent1:           r.param.value = gIdent.hub1; break;
		case kParamHubIdent2:           r.param.value = gIdent.hub2; break;
		case kParamHubIdent3:           r.param.value = gIdent.hub3; break;
		case kParamCoreIdent0:          r.param.value = gIdent.core0; break;
		case kParamCoreIdent1:          r.param.value = gIdent.core1; break;
		case kParamCoreIdent2:          r.param.value = gIdent.core2; break;
		case kParamTFU:                 r.param.value = 1; break;
		case kParamCacheFlush:          r.param.value = 1; break;
		/* (not here: compute jobs, performance counters, several syncobjs to a job, jobs for the CPU, 1 MiB pages) */
		case kParamCSD:
		case kParamPerfmon:
		case kParamMultisync:
		case kParamCPUQueue:
		case kParamSuperPages:          r.param.value = 0; break;
		default:                        ret = kIOReturnBadArgument; break;
		}
		break;
	case kSyncobjCreate:
		NEEDS(r.syncCreate);
		ret = syncNew(&r.syncCreate.handle);
		break;
	case kSyncobjDestroy:
	case kSyncGet:
	case kSyncSet:
		NEEDS_BYTES(selector == kSyncobjDestroy ? sizeof(r.syncDestroy) : sizeof(r.sync));     /* (both begin with the handle) */
		IOLockLock(gLock);
		s = sync(r.sync.handle);
		if (s == NULL) {
			ret = kIOReturnBadArgument;
		} else if (selector == kSyncobjDestroy) {
			*s = 0;
		} else if (selector == kSyncGet) {
			r.sync.job = *s - 1;
		} else {
			*s = MIN(r.sync.job, gQueued) + 1;      /* (a job that is not: nothing to wait for for ever) */
		}
		IOLockUnlock(gLock);
		break;
	case kSurfaceOpen:
		NEEDS(r.surface);
		ret = surfaceOpen(&r.surface);
		break;
	case kSyncobjWait:
		NEEDS_BYTES(offsetof(struct drm_syncobj_wait, deadline_nsec));
		ret = syncWait(&r.syncWait);
		break;
	default:
		ret = kIOReturnUnsupported;
		break;
	}
#undef NEEDS
#undef NEEDS_BYTES
	if (ret == kIOReturnSuccess && args->structureOutput != NULL) {
		args->structureOutputSize = MIN(args->structureOutputSize, (uint32_t) size);
		bcopy(&r, args->structureOutput, args->structureOutputSize);
	}
	return ret;
}

/*
 * The same calls as externalMethod, by IOConnectTrap3(connection, 0, selector, data, size): no Mach message to the
 * kernel and back, which on the Pi cost far more than the call itself (a job handed in: 10 us of 200). The struct is
 * read and written back in place. Everything a client holds is under gLock, so these need no lock of the client's.
 */
IOExternalTrap *
MiniV3DUserClient::getTargetAndTrapForIndex(IOService ** target, UInt32 index)
{
	static IOExternalTrap trap = { NULL, (IOTrap) &MiniV3DUserClient::trapCall };

	if (index != 0) {
		return NULL;
	}
	*target = this;
	return &trap;
}

IOReturn
MiniV3DUserClient::trapCall(void * selector, void * data, void * size, void *, void *, void *)
{
	uint64_t buf[64];
	IOExternalMethodArguments args;
	const size_t n = (size_t) (uintptr_t) size;
	IOReturn ret;

	if (n > sizeof(buf)) {
		return kIOReturnBadArgument;
	}
	if (n != 0 && copyin((user_addr_t) (uintptr_t) data, buf, n) != 0) {
		return kIOReturnBadArgument;
	}
	bzero(&args, sizeof(args));
	args.version = kIOExternalMethodArgumentsCurrentVersion;
	args.selector = (uint32_t) (uintptr_t) selector;
	args.structureInput = buf;
	args.structureInputSize = (uint32_t) n;
	args.structureOutput = buf;
	args.structureOutputSize = (uint32_t) n;
	ret = externalMethod(args.selector, &args, NULL, NULL, NULL);
	if (ret == kIOReturnSuccess && n != 0 && copyout(buf, (user_addr_t) (uintptr_t) data, args.structureOutputSize) != 0) {
		ret = kIOReturnBadArgument;
	}
	return ret;
}

/* The program is gone: its handles with it. A buffer a job in the queue names lasts until that job is over. */
IOReturn
MiniV3DUserClient::clientClose(void)
{
	V3DBuffer * gone = NULL;

	IOLockLock(gLock);
	fClosed = true;
	for (uint32_t i = 0; i < fBufferRoom; i++) {
		if (fBuffers[i] != NULL) {
			bufferDrop(fBuffers[i], &gone);
			fBuffers[i] = NULL;
		}
	}
	IOLockUnlock(gLock);
	buffersFree(gone);
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

void
MiniV3DUserClient::free(void)
{
	if (fBuffers != NULL) {
		IODelete(fBuffers, V3DBuffer *, fBufferRoom);
	}
	if (fSyncs != NULL) {
		IODelete(fSyncs, uint64_t, fSyncRoom);
	}
	IOUserClient::free();
}

static void
bringUp(void *, wait_result_t)
{
	uint32_t wait = 20;
	thread_t thread;
	(void) PE_parse_boot_argn("v3d_wait", &wait, sizeof(wait));
	(void) PE_parse_boot_argn("v3d_break", &gBreak, sizeof(gBreak));
	uint32_t pollMs = 0;
	(void) PE_parse_boot_argn("v3d_poll_us", &gPollUs, sizeof(gPollUs));
	if (PE_parse_boot_argn("v3d_poll_ms", &pollMs, sizeof(pollMs))) {
		gPollUs = pollMs * 1000;
	}
	{
		gPollUs = MAX(50U, MIN(gPollUs, 400000U));      /* (a job that has not moved in 500 ms is given up) */
	}
	IOSleep(wait * 1000);
	hakios_tl("v3d: starting the Pi 4's GPU\n");
	gLock = IOLockAlloc();
	gMMULock = IOLockAlloc();
	bool ok = gLock != NULL && gMMULock != NULL && registers() && powerOn(true) && ident() && mmuOn();
	if (ok) {
		interruptStart();
		ok = kernel_thread_start(&jobs, NULL, &thread) == KERN_SUCCESS;
		if (ok) {
			thread_set_thread_name(thread, "V3D jobs");
			thread_deallocate(thread);
			bool small = tfuCopy(64, 64);
			bool screen = tfuCopy(1920, 1080);
			ok = small && screen && !gDead;
		}
	}
	if (ok) {
		IOService * provider = IOService::getPlatform();
		MiniV3D * service = OSTypeAlloc(MiniV3D);
		gReady = true;
		if (service == NULL || provider == NULL || !service->init() || !service->attach(provider) || !service->start(provider)) {
			hakios_tl("v3d: cannot create the service\n");
			gReady = ok = false;
		}
		OSSafeReleaseNULL(service);
	}
	hakios_tl("v3d: interrupt %s: %llu came, the thread woken %llu times by one and %llu times by time\n",
	    gInterruptNub != NULL ? "registered" : "not registered", gStat.interrupts, gStat.byInterrupt, gStat.byTime);
	hakios_tl("v3d: %s\n", ok ? "PASS: power, ident, MMU and TFU jobs work; the service is there" : "FAIL (see the lines above)");
	thread_terminate(current_thread());
}

/* MiniIOSurface.h: until the V3D is done with the jobs that name the surface's pixels, for so long at most. */
bool
MiniIOSurfaceDrawn(MiniIOSurface * surface, uint64_t milliseconds)
{
	uint64_t job = 0;
	bool done = true;

	if (surface->drawn == 0 || gLock == NULL) {
		return true;
	}
	IOLockLock(gLock);
	for (V3DBuffer * b = gSurfaceBuffers; b != NULL; b = b->nextOfSurfaces) {
		if (b->surface == surface) {
			job = MAX(job, b->job);
		}
	}
	done = gDead || jobWait(job, milliseconds * NSEC_PER_MSEC);
	IOLockUnlock(gLock);
	return done;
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

bool
MiniIOSurfaceDrawn(__unused MiniIOSurface * surface, __unused uint64_t milliseconds)
{
	return true;
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
