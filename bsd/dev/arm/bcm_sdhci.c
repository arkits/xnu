/*
 * bcm_sdhci.c -- minimal SD card block device for the Raspberry Pi 4.
 *
 * Exposes the card behind a standard SDHCI controller as the BSD disk
 * /dev/sd0 (block) and /dev/rsd0 (raw), so the root file system can live on
 * the SD card (boot-arg rd=sd0) instead of a RAM disk.
 *
 * Programmed I/O, or ADMA2 when the controller's capabilities offer it. QEMU's
 * raspi4b controller does not, unless QEMU is built with rpi-xnu's patch
 * (scripts/build-qemu.sh). With PIO every 32-bit word of a sector is one access
 * to the data register: cheap under QEMU's instruction translation, but under
 * HVF each access leaves the guest, and reading the system from the card took
 * minutes. With ADMA2 a whole request is one command.
 * All register accesses are 32-bit, which the BCM2835-family EMMC requires.
 *
 * Boot-args:
 *   usbroot=1      use the USB stick HFSX partition instead of SD (2 for QEMU xHCI)
 *   sdhci=0x...    controller physical base (default 0xFE300000, the EMMC
 *                  controller QEMU's raspi4b wires the SD card to; a real
 *                  Pi 4 uses EMMC2 at 0xFE340000)
 *   sdclk=N        controller base clock in MHz when CAPABILITIES reports 0
 *   sd_dma=0       programmed I/O even when the controller offers ADMA2. The
 *                  addresses given to the controller are physical ones, which
 *                  is right for QEMU; a real Pi 4's EMMC2 has not been tried.
 */

#include <pexpert/arm64/board_config.h>
#if defined(ARM64_BOARD_CONFIG_BCM2711)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/buf.h>
#include <sys/conf.h>
#include <sys/disk.h>
#include <sys/fcntl.h>
#include <sys/proc.h>
#include <sys/uio.h>
#include <sys/errno.h>
#include <sys/reboot.h>
#include <sys/vnode.h>
#include <vm/vm_kern_xnu.h>
#include <miscfs/devfs/devfs.h>
#include <kern/clock.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);
extern void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);
extern void CleanPoC_DcacheRegion(vm_offset_t va, size_t length);

/* Register offsets (all accessed as 32-bit words). */
#define SD_ARG2         0x00
#define SD_BLKSIZECNT   0x04    /* [15:0] block size, [31:16] block count */
#define SD_ARG1         0x08
#define SD_CMDTM        0x0C    /* [15:0] transfer mode, [31:16] command */
#define SD_RESP0        0x10
#define SD_RESP1        0x14
#define SD_RESP2        0x18
#define SD_RESP3        0x1C
#define SD_DATA         0x20
#define SD_STATUS       0x24    /* present state */
#define SD_CONTROL0     0x28    /* host ctl, power ctl, block gap, wakeup */
#define SD_CONTROL1     0x2C    /* clock ctl, timeout, software reset */
#define SD_INTERRUPT    0x30    /* [15:0] normal, [31:16] error */
#define SD_IRPT_MASK    0x34
#define SD_IRPT_EN      0x38
#define SD_CAPS         0x40
#define SD_ADMA_LO      0x58    /* ADMA system address */
#define SD_ADMA_HI      0x5C

#define CAPS_ADMA2      (1u << 19)
#define C0_DMA_ADMA2_32 (2u << 3)       /* host control: DMA select */
#define C0_DMA_MASK     (3u << 3)

#define ST_CMD_INHIBIT  (1u << 0)
#define ST_DAT_INHIBIT  (1u << 1)
#define ST_CARD_IN      (1u << 16)

#define INT_CMD_DONE    (1u << 0)
#define INT_DATA_DONE   (1u << 1)
#define INT_WRITE_RDY   (1u << 4)
#define INT_READ_RDY    (1u << 5)
#define INT_ERROR       (1u << 15)
#define INT_ERR_MASK    0xFFFF0000u

#define C1_CLK_INTLEN   (1u << 0)
#define C1_CLK_STABLE   (1u << 1)
#define C1_CLK_EN       (1u << 2)
#define C1_TOUNIT_MAX   (0xEu << 16)
#define C1_SRST_HC      (1u << 24)
#define C1_SRST_CMD     (1u << 25)
#define C1_SRST_DATA    (1u << 26)

/* Command register flags (bits [7:0] of the command half-word). */
#define RSP_NONE        0x00
#define RSP_136         0x09    /* 136-bit, CRC check */
#define RSP_48          0x1A    /* 48-bit, CRC + index check */
#define RSP_48_NOCRC    0x02    /* R3: no CRC, no index */
#define RSP_48_BUSY     0x1B
#define CMD_DATA        0x20

/* Transfer mode bits. */
#define TM_DMA          (1u << 0)
#define TM_BLKCNT_EN    (1u << 1)
#define TM_AUTO_CMD12   (1u << 2)
#define TM_READ         (1u << 4)
#define TM_MULTI        (1u << 5)

#define SD_SECTOR       512u
#define SD_MAX_CHUNK    128u    /* sectors per command */
#define SD_DMA_CHUNK    4096u   /* sectors per command with ADMA2 (2 MiB) */

/* ADMA2 descriptor (32-bit addressing). */
struct adma2_desc {
	uint16_t attr;
	uint16_t len;           /* 0 means 65536 */
	uint32_t addr;
};
#define ADMA_VALID      (1u << 0)
#define ADMA_END        (1u << 1)
#define ADMA_TRAN       (2u << 4)
#define ADMA_MAX_LEN    0x10000u
#define ADMA_DESCS      512     /* 4 KiB: a 2 MiB request in pieces no smaller than 4 KiB */

/* In the kernel's data, which is physically contiguous: 4 KiB aligned, so in one page. */
static struct adma2_desc sd_adma[ADMA_DESCS] __attribute__((aligned(4096)));
static bool             sd_dma;

static vm_offset_t      sd_base;
static int              sd_state;       /* 0 untried, 1 ready, -1 failed */
static bool             sd_hc;          /* block addressed (SDHC/SDXC) */
static uint32_t         sd_rca;
static uint64_t         sd_sectors;     /* card size in 512-byte sectors */
static uint32_t         sd_blksize = SD_SECTOR; /* size of a buf_blkno unit */
static uint32_t         sd_base_mhz;
static int              sd_bmajor = -1, sd_cmajor = -1;

static LCK_GRP_DECLARE(sd_lck_grp, "bcm_sdhci");
static LCK_MTX_DECLARE(sd_lock, &sd_lck_grp);

static inline uint32_t
rd(uint32_t off)
{
	return *(volatile uint32_t *)(sd_base + off);
}

static inline void
wr(uint32_t off, uint32_t v)
{
	*(volatile uint32_t *)(sd_base + off) = v;
}

/* Spin until (reg & mask) == want, up to timeout_us. */
static int
sd_wait(uint32_t off, uint32_t mask, uint32_t want, uint32_t timeout_us)
{
	for (uint32_t t = 0; t < timeout_us; t += 10) {
		if ((rd(off) & mask) == want) {
			return 0;
		}
		delay(10);
	}
	return ETIMEDOUT;
}

static void
sd_reset_lines(void)
{
	wr(SD_CONTROL1, rd(SD_CONTROL1) | C1_SRST_CMD | C1_SRST_DATA);
	(void)sd_wait(SD_CONTROL1, C1_SRST_CMD | C1_SRST_DATA, 0, 100000);
}

/* Wait for any of the bits in `mask` (or an error) in the interrupt register. */
static int
sd_wait_int(uint32_t mask, uint32_t timeout_us)
{
	for (uint32_t t = 0; t < timeout_us; t += 2) {
		uint32_t v = rd(SD_INTERRUPT);
		if (v & (INT_ERROR | INT_ERR_MASK)) {
			printf("sd0: controller error, interrupt 0x%08x\n", v);
			wr(SD_INTERRUPT, v);
			sd_reset_lines();
			return EIO;
		}
		if (v & mask) {
			wr(SD_INTERRUPT, v & mask);
			return 0;
		}
		if (t > 200) {
			delay(2);
		}
	}
	printf("sd0: timeout waiting for interrupt 0x%x (status 0x%08x)\n",
	    mask, rd(SD_STATUS));
	sd_reset_lines();
	return ETIMEDOUT;
}

static int
sd_cmd(uint32_t idx, uint32_t arg, uint32_t flags, uint32_t tm, uint32_t resp[4])
{
	uint32_t inhibit = ST_CMD_INHIBIT;
	if ((flags & CMD_DATA) || flags == RSP_48_BUSY) {
		inhibit |= ST_DAT_INHIBIT;
	}
	if (sd_wait(SD_STATUS, inhibit, 0, 1000000)) {
		printf("sd0: CMD%u: lines busy (status 0x%08x)\n", idx, rd(SD_STATUS));
		sd_reset_lines();
		return EBUSY;
	}
	wr(SD_INTERRUPT, 0xFFFFFFFF);
	wr(SD_ARG1, arg);
	wr(SD_CMDTM, (((idx << 8) | flags) << 16) | tm);

	int err = sd_wait_int(INT_CMD_DONE, 1000000);
	if (err) {
		if (idx != 8) { /* CMD8 is allowed to fail on v1 cards */
			printf("sd0: CMD%u arg 0x%x failed (%d)\n", idx, arg, err);
		}
		return err;
	}
	if (resp) {
		resp[0] = rd(SD_RESP0);
		resp[1] = rd(SD_RESP1);
		resp[2] = rd(SD_RESP2);
		resp[3] = rd(SD_RESP3);
	}
	return 0;
}

static int
sd_acmd(uint32_t idx, uint32_t arg, uint32_t flags, uint32_t resp[4])
{
	int err = sd_cmd(55, sd_rca << 16, RSP_48, 0, NULL);
	if (err) {
		return err;
	}
	return sd_cmd(idx, arg, flags, 0, resp);
}

/* Program the SD clock to at most `khz`. */
static int
sd_set_clock(uint32_t khz)
{
	uint32_t c1 = rd(SD_CONTROL1);
	c1 &= ~(C1_CLK_EN | C1_CLK_INTLEN | 0xFFC0u);
	wr(SD_CONTROL1, c1);
	delay(10);

	uint32_t base_khz = sd_base_mhz * 1000;
	uint32_t div = 0;       /* 10-bit: SDCLK = base / (2 * div), 0 = base */
	if (base_khz > khz) {
		div = (base_khz + 2 * khz - 1) / (2 * khz);
		if (div > 0x3FF) {
			div = 0x3FF;
		}
	}
	c1 |= ((div & 0xFF) << 8) | (((div >> 8) & 0x3) << 6);
	c1 |= C1_CLK_INTLEN | C1_TOUNIT_MAX;
	wr(SD_CONTROL1, c1);
	if (sd_wait(SD_CONTROL1, C1_CLK_STABLE, C1_CLK_STABLE, 100000)) {
		printf("sd0: clock did not stabilise\n");
		return ETIMEDOUT;
	}
	wr(SD_CONTROL1, rd(SD_CONTROL1) | C1_CLK_EN);
	delay(1000);
	return 0;
}

static int
sd_card_init(void)
{
	uint32_t r[4];
	uint64_t phys = 0xFE300000ULL;
	uint32_t v;

	if (PE_parse_boot_argn("sdhci", &phys, sizeof(phys))) {
		printf("sd0: controller base overridden to 0x%llx\n", phys);
	}
	sd_base = ml_io_map((vm_offset_t)phys, 0x100);
	if (!sd_base) {
		return ENXIO;
	}

	wr(SD_CONTROL1, C1_SRST_HC);
	if (sd_wait(SD_CONTROL1, C1_SRST_HC, 0, 100000)) {
		printf("sd0: controller reset timed out\n");
		return ETIMEDOUT;
	}

	v = rd(SD_CAPS);
	sd_base_mhz = (v >> 8) & 0xFF;
	if (PE_parse_boot_argn("sdclk", &sd_base_mhz, sizeof(sd_base_mhz)) || sd_base_mhz == 0) {
		if (sd_base_mhz == 0) {
			sd_base_mhz = 100;
		}
	}
	printf("sd0: SDHCI at 0x%llx caps 0x%08x base clock %u MHz\n", phys, v, sd_base_mhz);

	if (!(rd(SD_STATUS) & ST_CARD_IN)) {
		/* A real Pi 4's EMMC2 has no card-detect line (its device tree says broken-cd): try the card anyway. */
		printf("sd0: card detect says no card (status 0x%08x); trying anyway\n", rd(SD_STATUS));
	}

	/* 3.3V bus power on, 1-bit bus. */
	wr(SD_CONTROL0, 0x0F00);
	delay(2000);
	wr(SD_IRPT_EN, 0);
	wr(SD_IRPT_MASK, 0xFFFFFFFF);
	wr(SD_INTERRUPT, 0xFFFFFFFF);

	if (sd_set_clock(400)) {
		return ETIMEDOUT;
	}

	(void)sd_cmd(0, 0, RSP_NONE, 0, NULL);
	bool v2 = sd_cmd(8, 0x1AA, RSP_48, 0, r) == 0 && (r[0] & 0xFFF) == 0x1AA;

	uint32_t ocr = 0;
	for (int i = 0; i < 1000; i++) {
		if (sd_acmd(41, (v2 ? 0x40000000u : 0) | 0x00FF8000u, RSP_48_NOCRC, r)) {
			return EIO;
		}
		ocr = r[0];
		if (ocr & 0x80000000u) {
			break;
		}
		delay(1000);
	}
	if (!(ocr & 0x80000000u)) {
		printf("sd0: card never left the busy state (OCR 0x%08x)\n", ocr);
		return ETIMEDOUT;
	}
	sd_hc = (ocr & 0x40000000u) != 0;

	if (sd_cmd(2, 0, RSP_136, 0, NULL) ||
	    sd_cmd(3, 0, RSP_48, 0, r)) {
		return EIO;
	}
	sd_rca = r[0] >> 16;

	/*
	 * CSD. The controller drops the CRC byte, so CSD bit n is response bit
	 * (n - 8) of the 128-bit value r[3]:r[2]:r[1]:r[0].
	 */
	if (sd_cmd(9, sd_rca << 16, RSP_136, 0, r)) {
		return EIO;
	}
	uint32_t csd_ver = (r[3] >> 22) & 0x3;
	if (csd_ver == 1) {
		uint64_t c_size = (r[1] >> 8) & 0x3FFFFF;       /* CSD [69:48] */
		sd_sectors = (c_size + 1) * 1024;
	} else {
		uint32_t read_bl_len = (r[2] >> 8) & 0xF;      /* CSD [83:80] */
		uint32_t c_size = ((r[2] & 0x3) << 10) | (r[1] >> 22); /* CSD [73:62] */
		uint32_t c_mult = (r[1] >> 7) & 0x7;           /* CSD [49:47] */
		uint64_t bytes = (uint64_t)(c_size + 1) << (c_mult + 2 + read_bl_len);
		sd_sectors = bytes / SD_SECTOR;
	}

	if (sd_cmd(7, sd_rca << 16, RSP_48_BUSY, 0, NULL)) {
		return EIO;
	}
	if (!sd_hc && sd_cmd(16, SD_SECTOR, RSP_48, 0, NULL)) {
		return EIO;
	}
	/* 4-bit bus: ACMD6 then the host control data-width bit. */
	if (sd_acmd(6, 2, RSP_48, NULL) == 0) {
		wr(SD_CONTROL0, rd(SD_CONTROL0) | 0x2);
	}
	if (sd_set_clock(25000)) {
		return ETIMEDOUT;
	}

	uint32_t want_dma = 1;
	(void)PE_parse_boot_argn("sd_dma", &want_dma, sizeof(want_dma));
	sd_dma = want_dma != 0 && (rd(SD_CAPS) & CAPS_ADMA2) != 0;
	if (sd_dma) {
		wr(SD_CONTROL0, (rd(SD_CONTROL0) & ~C0_DMA_MASK) | C0_DMA_ADMA2_32);
	}

	printf("sd0: %s card, RCA 0x%04x, %llu sectors (%llu MiB), %s\n",
	    sd_hc ? "SDHC/SDXC" : "SDSC", sd_rca, sd_sectors,
	    (sd_sectors * SD_SECTOR) >> 20, sd_dma ? "ADMA2" : "programmed I/O");
	return 0;
}

/*
 * Transfer `count` sectors starting at `lba` with ADMA2: the buffer's pages in a descriptor table, one
 * command a chunk. Returns ENOTSUP, before touching the controller, if the buffer is not word aligned
 * or its physical pieces do not fit the table.
 */
static int
sd_xfer_dma(bool is_read, uint64_t lba, uint32_t count, vm_offset_t buf)
{
	while (count) {
		uint32_t n = MIN(count, SD_DMA_CHUNK);
		uint32_t bytes = n * SD_SECTOR;
		uint32_t d = 0;

		if (buf & 3) {
			return ENOTSUP;
		}
		for (uint32_t done = 0; done < bytes;) {
			vm_offset_t va = buf + done;
			uint32_t piece = MIN(bytes - done, (uint32_t)(PAGE_SIZE - (va & PAGE_MASK)));
			uint64_t pa = kvtophys(va);

			if (pa == 0 || pa + piece > (1ULL << 32)) {
				return ENOTSUP;
			}
			if (d > 0 && sd_adma[d - 1].addr + (sd_adma[d - 1].len ? sd_adma[d - 1].len : ADMA_MAX_LEN) == pa &&
			    (sd_adma[d - 1].len ? sd_adma[d - 1].len : ADMA_MAX_LEN) + piece < ADMA_MAX_LEN) {
				sd_adma[d - 1].len += piece;
			} else {
				if (d == ADMA_DESCS) {
					return ENOTSUP;
				}
				sd_adma[d].attr = ADMA_VALID | ADMA_TRAN;
				sd_adma[d].len = (uint16_t)piece;
				sd_adma[d].addr = (uint32_t)pa;
				d++;
			}
			done += piece;
		}
		sd_adma[d - 1].attr |= ADMA_END;
		CleanPoC_DcacheRegion((vm_offset_t)sd_adma, d * sizeof(sd_adma[0]));
		/* written data to memory; read: nothing of ours left in the cache to be written over the card's */
		if (is_read) {
			FlushPoC_DcacheRegion(buf, bytes);
		} else {
			CleanPoC_DcacheRegion(buf, bytes);
		}

		uint64_t table = kvtophys((vm_offset_t)sd_adma);
		uint32_t addr = sd_hc ? (uint32_t)lba : (uint32_t)(lba * SD_SECTOR);
		uint32_t tm = TM_DMA | TM_BLKCNT_EN | (is_read ? TM_READ : 0);
		uint32_t idx;

		if (n > 1) {
			tm |= TM_MULTI | TM_AUTO_CMD12;
			idx = is_read ? 18 : 25;
		} else {
			idx = is_read ? 17 : 24;
		}
		wr(SD_ADMA_LO, (uint32_t)table);
		wr(SD_ADMA_HI, (uint32_t)(table >> 32));
		/* block size 512, and the SDMA boundary field at its largest (ADMA2 ignores it) */
		wr(SD_BLKSIZECNT, (n << 16) | (7u << 12) | SD_SECTOR);
		int err = sd_cmd(idx, addr, RSP_48 | CMD_DATA, tm, NULL);
		if (err == 0) {
			err = sd_wait_int(INT_DATA_DONE, 5000000);
		}
		if (is_read) {
			FlushPoC_DcacheRegion(buf, bytes);
		}
		if (err) {
			printf("sd0: ADMA2 %s lba %llu, %u sectors failed (%d)\n", is_read ? "read" : "write", lba, n, err);
			return err;
		}
		lba += n;
		count -= n;
		buf += bytes;
	}
	return 0;
}

/* Transfer `count` sectors starting at `lba` using programmed I/O. */
static int
sd_xfer(bool is_read, uint64_t lba, uint32_t count, uint32_t *buf)
{
	while (count) {
		uint32_t n = MIN(count, SD_MAX_CHUNK);
		uint32_t addr = sd_hc ? (uint32_t)lba : (uint32_t)(lba * SD_SECTOR);
		uint32_t tm = TM_BLKCNT_EN | (is_read ? TM_READ : 0);
		uint32_t idx;

		if (n > 1) {
			tm |= TM_MULTI | TM_AUTO_CMD12;
			idx = is_read ? 18 : 25;
		} else {
			idx = is_read ? 17 : 24;
		}
		wr(SD_BLKSIZECNT, (n << 16) | SD_SECTOR);
		int err = sd_cmd(idx, addr, RSP_48 | CMD_DATA, tm, NULL);
		if (err) {
			return err;
		}
		for (uint32_t b = 0; b < n; b++) {
			err = sd_wait_int(is_read ? INT_READ_RDY : INT_WRITE_RDY, 2000000);
			if (err) {
				printf("sd0: %s lba %llu block %u/%u failed\n",
				    is_read ? "read" : "write", lba, b, n);
				return err;
			}
			if (is_read) {
				for (int w = 0; w < SD_SECTOR / 4; w++) {
					*buf++ = rd(SD_DATA);
				}
			} else {
				for (int w = 0; w < SD_SECTOR / 4; w++) {
					wr(SD_DATA, *buf++);
				}
			}
		}
		err = sd_wait_int(INT_DATA_DONE, 2000000);
		if (err) {
			return err;
		}
		lba += n;
		count -= n;
	}
	return 0;
}

#include "bcm_usb_root.h"

static void uq_start(void);

static int
sd_ensure_ready(void)
{
	int ret;
	lck_mtx_lock(&sd_lock);
	if (sd_state == 0) {
		uint32_t usb = 0;
		(void)PE_parse_boot_argn("usbroot", &usb, sizeof(usb));
		int err = usb ? ux_init(usb == 2) : sd_card_init();
		sd_state = err == 0 ? 1 : -1;
		if (usb && err == 0) {
			ux_kbd_start();
			uq_start();
		}
	}
	ret = sd_state == 1 ? 0 : ENXIO;
	lck_mtx_unlock(&sd_lock);
	return ret;
}

/*
 * tvpi: what the stick is asked for, written down every ten seconds that it is asked for something: reads and writes,
 * their bytes and microseconds (each transfer waits for the stick, in the thread that asked), by size (< 16 KB, 64 KB,
 * 256 KB, more) and the longest. An app that takes seconds to open waits here, or not.
 */
static struct {
	uint64_t count[2], bytes[2], us[2], most[2], bySize[2][4];
	uint64_t since;
	uint64_t flushes, flush_us;     /* SYNCHRONIZE CACHE: the stick is as busy */
} ux_stat;

/* Who writes, and what: by the file's name (its volume's own structures: "-") and the program whose thread it is. */
static struct ux_writer {
	char file[28], who[20];
	uint32_t count;
	uint64_t bytes, us;
} ux_writers[96];
static uint32_t ux_writers_lost;
static LCK_MTX_DECLARE(sd_note_lock, &sd_lck_grp);      /* the writers' table; after sd_lock */

static void
ux_note_writer(buf_t bp, uint32_t bytes, uint64_t us)
{
	vnode_t vp = buf_vnode(bp);
	const char *name = vp != NULL ? vnode_getname(vp) : NULL;
	const char *file = name != NULL ? name : "-";
	char who[20];

	proc_selfname(who, sizeof(who));
	for (unsigned i = 0; i < sizeof(ux_writers) / sizeof(ux_writers[0]); i++) {
		struct ux_writer *w = &ux_writers[i];

		if (w->count == 0) {
			strlcpy(w->file, file, sizeof(w->file));
			strlcpy(w->who, who, sizeof(w->who));
		} else if (strncmp(w->file, file, sizeof(w->file) - 1) != 0 || strncmp(w->who, who, sizeof(w->who)) != 0) {
			continue;
		}
		w->count++;
		w->bytes += bytes;
		w->us += us;
		goto out;
	}
	ux_writers_lost++;
out:
	if (name != NULL) {
		vnode_putname(name);
	}
}

static void
ux_tell_writers(void)
{
	for (unsigned line = 0; line < 3; line++) {
		char text[330];
		int n = 0;

		text[0] = 0;
		for (unsigned k = 0; k < 4; k++) {
			struct ux_writer *most = NULL;

			for (unsigned i = 0; i < sizeof(ux_writers) / sizeof(ux_writers[0]); i++) {
				if (ux_writers[i].count != 0 && (most == NULL || ux_writers[i].bytes > most->bytes)) {
					most = &ux_writers[i];
				}
			}
			if (most == NULL || most->bytes == 0) {
				break;
			}
			n += scnprintf(text + n, sizeof(text) - n, "%s%s by %s %u, %llu KB, %llu ms", k ? "; " : "", most->file,
			    most->who, most->count, most->bytes >> 10, most->us / 1000);
			most->bytes = 0;
		}
		if (n == 0) {
			break;
		}
		printf("usbroot: written: %s\n", text);
	}
	if (ux_writers_lost != 0) {
		printf("usbroot: written: %u more\n", ux_writers_lost);
	}
	bzero(ux_writers, sizeof(ux_writers));
	ux_writers_lost = 0;
}

static void
ux_note(bool read, uint32_t bytes, uint64_t us)
{
	uint64_t now;
	unsigned r = read ? 0 : 1;

	ux_stat.count[r]++;
	ux_stat.bytes[r] += bytes;
	ux_stat.us[r] += us;
	ux_stat.most[r] = us > ux_stat.most[r] ? us : ux_stat.most[r];
	ux_stat.bySize[r][bytes < 16384 ? 0 : bytes < 65536 ? 1 : bytes < 262144 ? 2 : 3]++;
	absolutetime_to_nanoseconds(mach_absolute_time(), &now);
	now /= 1000;
	if (ux_stat.since == 0) {
		ux_stat.since = now;
	}
	if (now - ux_stat.since < 10000000) {
		return;
	}
	for (r = 0; r < 2; r++) {
		if (ux_stat.count[r] != 0) {
			printf("usbroot: %llu s: %llu %s, %llu KB in %llu ms (%llu us each, %llu at most); by size (< 16 KB, 64, 256, "
			    "more) %llu %llu %llu %llu\n", (now - ux_stat.since) / 1000000, ux_stat.count[r], r ? "writes" : "reads",
			    ux_stat.bytes[r] >> 10, ux_stat.us[r] / 1000, ux_stat.us[r] / ux_stat.count[r], ux_stat.most[r],
			    ux_stat.bySize[r][0], ux_stat.bySize[r][1], ux_stat.bySize[r][2], ux_stat.bySize[r][3]);
		}
	}
	if (ux_stat.flushes != 0) {
		printf("usbroot: %llu s: %llu flushes in %llu ms\n", (now - ux_stat.since) / 1000000, ux_stat.flushes,
		    ux_stat.flush_us / 1000);
	}
	lck_mtx_lock(&sd_note_lock);
	ux_tell_writers();
	lck_mtx_unlock(&sd_note_lock);
	bzero(&ux_stat, sizeof(ux_stat));
	ux_stat.since = now;
}

#include "bcm_usb_queue.h"

static void
sd_strategy(buf_t bp)
{
	caddr_t vaddr;
	int err = 0;

	if (minor(buf_device(bp)) != 0 || sd_ensure_ready()) {
		buf_seterror(bp, ENXIO);
		buf_biodone(bp);
		return;
	}

	uint64_t bytes = sd_sectors * SD_SECTOR;
	uint64_t off = (uint64_t)buf_blkno(bp) * sd_blksize;
	uint32_t count = buf_count(bp);

	buf_setresid(bp, count);
	if (off >= bytes) {
		if (off != bytes) {
			buf_seterror(bp, EINVAL);
		}
		buf_biodone(bp);
		return;
	}
	if (off + count > bytes) {
		count = (uint32_t)(bytes - off);
	}
	if ((off % SD_SECTOR) || (count % SD_SECTOR)) {
		buf_seterror(bp, EINVAL);
		buf_biodone(bp);
		return;
	}
	if (buf_map(bp, &vaddr)) {
		buf_seterror(bp, EIO);
		buf_biodone(bp);
		return;
	}

	bool is_read = (buf_flags(bp) & B_READ) != 0;
	if (ux_active && uq_size != 0) {
		uint64_t lba = off / SD_SECTOR, began = mach_absolute_time(), us;
		bool all = false;

		if (is_read) {
			lck_mtx_lock(&uq_lock);
			all = uq_look(lba, count / SD_SECTOR, (uint8_t *)vaddr);
			lck_mtx_unlock(&uq_lock);
			if (!all) {
				lck_mtx_lock(&sd_lock);
				began = mach_absolute_time();
				err = ux_xfer(true, lba, count / SD_SECTOR, vaddr);
				uq_read_at = mach_absolute_time();
				absolutetime_to_nanoseconds(uq_read_at - began, &us);
				ux_note(true, count, us / 1000);
				lck_mtx_lock(&uq_lock);
				(void)uq_look(lba, count / SD_SECTOR, (uint8_t *)vaddr);
				lck_mtx_unlock(&uq_lock);
				lck_mtx_unlock(&sd_lock);
			}
		} else {
			err = uq_write(lba, count / SD_SECTOR, (const uint8_t *)vaddr);
			absolutetime_to_nanoseconds(mach_absolute_time() - began, &us);
			lck_mtx_lock(&sd_note_lock);
			ux_note_writer(bp, count, us / 1000);
			lck_mtx_unlock(&sd_note_lock);
			if (get_system_inshutdown()) {
				uq_drain();
			}
		}
		goto done;
	}
	lck_mtx_lock(&sd_lock);
	err = ENOTSUP;
	if (ux_active) {
		uint64_t began = mach_absolute_time(), us;

		err = ux_xfer(is_read, off / SD_SECTOR, count / SD_SECTOR, vaddr);
		absolutetime_to_nanoseconds(mach_absolute_time() - began, &us);
		us /= 1000;
		if (!is_read) {
			lck_mtx_lock(&sd_note_lock);
			ux_note_writer(bp, count, us);
			lck_mtx_unlock(&sd_note_lock);
		}
		ux_note(is_read, count, us);
	} else if (sd_dma) {
		err = sd_xfer_dma(is_read, off / SD_SECTOR, count / SD_SECTOR, (vm_offset_t)vaddr);
	}
	if (err != ENOTSUP) {
		/* done by DMA, or failed */
	} else if (((uintptr_t)vaddr & 3) == 0) {
		err = sd_xfer(is_read, off / SD_SECTOR, count / SD_SECTOR, (uint32_t *)(void *)vaddr);
	} else {
		/* Unaligned buffer: go a sector at a time through a bounce word buffer. */
		uint32_t tmp[SD_SECTOR / 4];
		for (uint32_t done = 0; done < count && !err; done += SD_SECTOR) {
			if (!is_read) {
				memcpy(tmp, vaddr + done, SD_SECTOR);
			}
			err = sd_xfer(is_read, (off + done) / SD_SECTOR, 1, tmp);
			if (is_read && !err) {
				memcpy(vaddr + done, tmp, SD_SECTOR);
			}
		}
	}
	lck_mtx_unlock(&sd_lock);
done:
	buf_unmap(bp);

	if (err) {
		buf_seterror(bp, EIO);
	} else {
		buf_setresid(bp, buf_count(bp) - count);
	}
	buf_biodone(bp);
}

static int
sd_open(dev_t dev, __unused int flags, __unused int devtype, __unused proc_t p)
{
	if (minor(dev) != 0) {
		return ENXIO;
	}
	return sd_ensure_ready();
}

static int
sd_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused proc_t p)
{
	return 0;
}

static int
sd_size(dev_t dev)
{
	if (minor(dev) != 0 || sd_ensure_ready()) {
		return -1;
	}
	return (int)sd_blksize;
}

static int
sd_ioctl(dev_t dev, u_long cmd, caddr_t data, int is_char)
{
	uint32_t *f = (uint32_t *)(void *)data;
	uint64_t *o = (uint64_t *)(void *)data;

	if (minor(dev) != 0 || sd_ensure_ready()) {
		return ENXIO;
	}
	switch (cmd) {
	case DKIOCGETMAXBLOCKCOUNTREAD:
	case DKIOCGETMAXBLOCKCOUNTWRITE:
		*o = 2048;
		return 0;
	case DKIOCGETMAXSEGMENTCOUNTREAD:
	case DKIOCGETMAXSEGMENTCOUNTWRITE:
		*o = 32;
		return 0;
	case DKIOCGETBLOCKSIZE:
	case DKIOCGETPHYSICALBLOCKSIZE:
		*f = (cmd == DKIOCGETBLOCKSIZE) ? sd_blksize : SD_SECTOR;
		return 0;
	case DKIOCSETBLOCKSIZE:
		if (is_char) {
			return ENODEV;
		}
		if (*f < SD_SECTOR || (*f & (*f - 1))) {
			return EINVAL;
		}
		sd_blksize = *f;
		return 0;
	case DKIOCISWRITABLE:
		*f = 1;
		return 0;
	case DKIOCGETBLOCKCOUNT:
		*o = (sd_sectors * SD_SECTOR) / sd_blksize;
		return 0;
	case DKIOCSYNCHRONIZE:
	case DKIOCSYNCHRONIZECACHE:
		if (ux_active && uq_size != 0) {
			int err = uq_flush();
			if (get_system_inshutdown()) {
				uq_drain();
			}
			return err;
		}
		if (ux_active) {
			lck_mtx_lock(&sd_lock);
			uint64_t began = mach_absolute_time(), ns;
			int err = ux_flush();
			absolutetime_to_nanoseconds(mach_absolute_time() - began, &ns);
			ux_stat.flushes++;
			ux_stat.flush_us += ns / 1000;
			lck_mtx_unlock(&sd_lock);
			return err;
		}
		return 0;
	default:
		return ENOTTY;
	}
}

static int
sd_bioctl(dev_t dev, u_long cmd, caddr_t data, __unused int flag, __unused proc_t p)
{
	return sd_ioctl(dev, cmd, data, 0);
}

static int
sd_cioctl(dev_t dev, u_long cmd, caddr_t data, __unused int flag, __unused proc_t p)
{
	return sd_ioctl(dev, cmd, data, 1);
}

static int
sd_rw(dev_t dev, struct uio *uio, __unused int ioflag)
{
	return physio(sd_strategy, NULL, dev,
	           uio_rw(uio) == UIO_READ ? B_READ : B_WRITE, minphys, uio, SD_SECTOR);
}

static const struct bdevsw sd_bdevsw = {
	.d_open     = sd_open,
	.d_close    = sd_close,
	.d_strategy = sd_strategy,
	.d_ioctl    = sd_bioctl,
	.d_dump     = eno_dump,
	.d_psize    = sd_size,
	.d_type     = D_DISK,
};

static const struct cdevsw sd_cdevsw = {
	.d_open       = sd_open,
	.d_close      = sd_close,
	.d_read       = sd_rw,
	.d_write      = sd_rw,
	.d_ioctl      = sd_cioctl,
	.d_stop       = eno_stop,
	.d_reset      = eno_reset,
	.d_ttys       = NULL,
	.d_select     = eno_select,
	.d_mmap       = eno_mmap,
	.d_strategy   = eno_strat,
	.d_reserved_1 = eno_getc,
	.d_reserved_2 = eno_putc,
	.d_type       = D_DISK,
};

/*
 * Called from IOFindBSDRoot for rd=sd0. Brings up the card, registers the
 * device switch entries and devfs nodes, and returns the block dev_t, or -1.
 */
dev_t bcm_sdhci_root_dev(void);
dev_t
bcm_sdhci_root_dev(void)
{
	if (sd_bmajor < 0) {
		if (sd_ensure_ready()) {
			return -1;
		}
		sd_bmajor = bdevsw_add(-1, &sd_bdevsw);
		if (sd_bmajor < 0) {
			printf("sd0: bdevsw_add failed\n");
			return -1;
		}
		sd_cmajor = cdevsw_add_with_bdev(-1, &sd_cdevsw, sd_bmajor);
		if (sd_cmajor < 0) {
			printf("sd0: cdevsw_add failed\n");
			return -1;
		}
		devfs_make_node(makedev(sd_bmajor, 0), DEVFS_BLOCK,
		    UID_ROOT, GID_OPERATOR, 0640, "sd0");
		devfs_make_node(makedev(sd_cmajor, 0), DEVFS_CHAR,
		    UID_ROOT, GID_OPERATOR, 0640, "rsd0");
	}
	return makedev(sd_bmajor, 0);
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
