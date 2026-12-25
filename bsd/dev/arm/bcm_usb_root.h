/*
 * Polled BCM2711 USB root transport. Included by bcm_sdhci.c so the two
 * mutually exclusive root transports share the BSD disk and its mutex.
 * One directly attached SuperSpeed SCSI transparent bulk-only device, and a boot-protocol
 * keyboard on another port or behind a USB 2.0 hub (bcm_usb_kbd.h).
 * All DMA is to private, cache-line isolated buffers, below 1 GiB.
 */
#define UX_PAGE 4096
#define UX_TRBS 128
#define UX_TYPE(n) ((uint32_t)(n) << 10)
#define UX_IOC (1U << 5)
#define UX_ROOT_LBA 524288U   /* immediately after the 256 MiB boot image */
#define UX_SIGNATURE 0x58555052U /* RPUX in the MBR disk signature */

struct ux_trb {
	uint64_t addr;
	uint32_t status, flags;
};
struct ux_ring {
	struct ux_trb trb[UX_TRBS];
	unsigned next, cycle;
} __attribute__((aligned(UX_PAGE)));

static struct {
	uint64_t dcbaa[256], erst[8], scratch[32];
	/* Keep each ring and context inside a single 4 KiB page. */
	uint32_t input[UX_PAGE / 4] __attribute__((aligned(UX_PAGE)));
	uint32_t output[UX_PAGE / 4];
	struct ux_trb event[UX_TRBS];
	struct ux_ring cmd, control, rx, tx;
	uint32_t mail[48] __attribute__((aligned(64)));
	uint8_t cbw[64], csw[64], desc[1024];
	/* bcm_usb_kbd.h: a hub's and a keyboard's device contexts and rings, and the report buffer. */
	uint32_t kout[2][UX_PAGE / 4] __attribute__((aligned(UX_PAGE)));
	struct ux_ring hctl, kctl, kint;
	uint8_t kreport[64] __attribute__((aligned(64)));
	uint8_t pages[32][UX_PAGE] __attribute__((aligned(UX_PAGE)));
	uint8_t bounce[2 * 65536];
} ux __attribute__((aligned(UX_PAGE)));

static vm_offset_t ux_op, ux_db, ux_ir;
static uint8_t *ux_data;
static unsigned ux_evt, ux_ccs, ux_slot, ux_in, ux_out, ux_tag;
static unsigned ux_stride, ux_ports, ux_dport;   /* context size in words, root ports, the stick's port */
static bool ux_active, ux_failed;
/* The keyboard's interrupt endpoint (0: none) and its last completion, taken off the event ring by whoever drains it. */
static unsigned ux_kslot, ux_kdci, ux_kcode, ux_klen;
static bool ux_kdone;
static uint64_t ux_kat;         /* when that was */

/*
 * Who waits for the stick's lock (sd_lock) and goes before the queue's writes (bcm_usb_queue.h): reads and the keyboard.
 * The mutex is not fair. The queue's thread, which gave it up and took it again at once, had it for as long as there
 * was something to write: 34 s on the Pi, with the window server waiting for a shader, and no key got through.
 * usbfair=0: as it was, to compare with.
 */
static uint32_t ux_wanted, ux_fair = 1;
#define UX_LOCK_FIRST() do {                                    \
	os_atomic_inc(&ux_wanted, relaxed);                     \
	lck_mtx_lock(&sd_lock);                                 \
	os_atomic_dec(&ux_wanted, relaxed);                     \
} while (0)
static void uk_deliver(void);
static uint64_t tvpi_key_at;    /* the last report of the keyboard */

/*
 * tvpi: what the stick is asked for, written down every ten seconds that it is asked for something: reads and writes,
 * their bytes and microseconds (each transfer waits for the stick, in the thread that asked), by size (< 16 KB, 64 KB,
 * 256 KB, more) and the longest. An app that takes seconds to open waits here, or not.
 */
static struct {
	uint64_t count[2], bytes[2], us[2], most[2], bySize[2][4];
	uint64_t since;
	uint64_t flushes, flush_us;     /* SYNCHRONIZE CACHE: the stick is as busy */
	uint64_t turn_most, key_most;   /* the longest a read waited for sd_lock, and a key for someone to take it */
} ux_stat;

static uint64_t
ux_pa(const void *p)
{
	return kvtophys((vm_offset_t)p);
}

static void
ux_sync(void *p, unsigned len)
{
	FlushPoC_DcacheRegion((vm_offset_t)p, len);
	__asm__ volatile("dsb sy" ::: "memory");
}

static uint32_t
ux_read(vm_offset_t reg)
{
	uint32_t v = *(volatile uint32_t *)reg;
	__asm__ volatile("dmb sy" ::: "memory");
	return v;
}

static void
ux_write(vm_offset_t reg, uint32_t v)
{
	__asm__ volatile("dsb sy" ::: "memory");
	*(volatile uint32_t *)reg = v;
	__asm__ volatile("dsb sy" ::: "memory");
}

static void
ux_ptr(vm_offset_t reg, uint64_t v)
{
	ux_write(reg, (uint32_t)v);
	ux_write(reg + 4, (uint32_t)(v >> 32));
}

static bool
ux_wait(vm_offset_t reg, uint32_t mask, uint32_t want)
{
	for (unsigned i = 0; i < 20000; i++) {
		if ((ux_read(reg) & mask) == want) {
			return true;
		}
		delay(50);
	}
	printf("usbroot: timeout reg %x value %x\n", (unsigned)(reg & 0xffff), ux_read(reg));
	return false;
}

static vm_offset_t ux_mbox_base;
/* Held from filling ux.mail to reading the reply: the keyboard thread and the GPU driver call the firmware too. */
static LCK_GRP_DECLARE(ux_mail_grp, "bcm2711_mbox");
static LCK_MTX_DECLARE(ux_mail_lock, &ux_mail_grp);

/* A firmware property call (mailbox channel 8) in ux.mail, words[0] its size in bytes. False: no reply. */
static bool
ux_mbox(void)
{
	vm_offset_t m = ux_mbox_base;
	if (!m) {
		m = ux_mbox_base = ml_io_map(0xfe00b880, 0x40);
	}
	uint32_t msg = (uint32_t)ux_pa(ux.mail) | 0xc0000008U;
	ux_sync(ux.mail, sizeof(ux.mail));
	if (!m || !ux_wait(m + 0x38, 0x80000000, 0)) {
		return false;
	}
	ux_write(m + 0x20, msg);
	for (unsigned i = 0; i < 32; i++) {
		if (!ux_wait(m + 0x18, 0x40000000, 0)) {
			return false;
		}
		if (ux_read(m) == msg) {
			ux_sync(ux.mail, sizeof(ux.mail));
			return true;
		}
	}
	return false;
}

/* The same for code outside this file (iokit/Kernel/MiniV3D.cpp): count words in and out, words[0] the size in bytes. */
bool bcm2711_fw_property(uint32_t *words, unsigned count);
bool
bcm2711_fw_property(uint32_t *words, unsigned count)
{
	if (count < 6 || count > sizeof(ux.mail) / 4) {
		return false;
	}
	lck_mtx_lock(&ux_mail_lock);
	bzero(ux.mail, sizeof(ux.mail));
	bcopy(words, ux.mail, count * 4);
	bool ok = ux_mbox() && ux.mail[1] == 0x80000000U;
	bcopy(ux.mail, words, count * 4);
	lck_mtx_unlock(&ux_mail_lock);
	return ok;
}

/* Reset the Pi 4 PCIe bridge and ask VideoCore to reload VL805 firmware. */
static bool
ux_pcie(void)
{
	vm_offset_t p = ml_io_map(0xfd500000, 0xa000);
	if (!p) {
		return false;
	}
	ux_write(p + 0x9210, ux_read(p + 0x9210) | 3);
	delay(200);
	ux_write(p + 0x9210, ux_read(p + 0x9210) & ~2U);
	ux_write(p + 0x4204, ux_read(p + 0x4204) & ~(1U << 27));
	delay(200);
	/* 1 GiB inbound DMA window at bus 0, 128-byte bursts. */
	ux_write(p + 0x4008, (ux_read(p + 0x4008) & ~0xf8300000U) | (15U << 27) | 0x3000);
	ux_write(p + 0x402c, 0);
	ux_write(p + 0x403c, 0);
	ux_ptr(p + 0x4034, 15);
	ux_write(p + 0x4310, ~0U);
	ux_write(p + 0x4308, ~0U);
	ux_write(p + 0x9210, ux_read(p + 0x9210) & ~1U);
	delay(100000);
	if (!ux_wait(p + 0x4068, 0x30, 0x30)) {
		return false;
	}
	/* CPU 0x600000000 -> PCI bus 0xc0000000, 1 MiB. */
	ux_ptr(p + 0x400c, 0xc0000000);
	ux_write(p + 0x4070, 0);
	ux_write(p + 0x4080, 6);
	ux_write(p + 0x4084, 6);
	ux_write(p + 0x43c, (ux_read(p + 0x43c) & 0xff000000U) | 0x060400);
	ux_write(p + 0x188, ux_read(p + 0x188) & ~12U);
	ux_write(p + 0x4204, ux_read(p + 0x4204) | 2);
	ux_write(p + 0x18, 0x10100);
	ux_write(p + 0x20, 0xc000c000);
	ux_write(p + 4, 6);
	lck_mtx_lock(&ux_mail_lock);
	bzero(ux.mail, sizeof(ux.mail));
	ux.mail[0] = 28;
	ux.mail[2] = 0x00030058;
	ux.mail[3] = ux.mail[4] = 4;
	ux.mail[5] = 1U << 20;
	bool told = ux_mbox() && ux.mail[1] == 0x80000000U;
	uint32_t code = ux.mail[1];
	lck_mtx_unlock(&ux_mail_lock);
	if (!told) {
		printf("usbroot: VL805 firmware notification failed (%x)\n", code);
		return false;
	}
	delay(100000);
	ux_write(p + 0x9000, 1U << 20);
	vm_offset_t ep = p + 0x8000;
	uint32_t id = ux_read(ep);
	printf("usbroot: PCI 01:00.0 id %08x\n", id);
	if (id != 0x34831106 || (ux_read(ep + 8) >> 8) != 0x0c0330) {
		return false;
	}
	ux_write(ep + 4, 0);
	ux_ptr(ep + 0x10, 0xc0000000);
	ux_write(ep + 4, 0x406);
	return true;
}

static uint64_t
ux_ring_start(struct ux_ring *r)
{
	r->cycle = 1;
	return ux_pa(r->trb) | 1;
}

/* Producer cycle toggles on the Link TRB. One synchronous TD per endpoint. */
static void
ux_queue(struct ux_ring *r, uint64_t addr, uint32_t status, uint32_t flags)
{
	struct ux_trb *t = &r->trb[r->next++];
	*t = (struct ux_trb){addr, status, flags | r->cycle};
	ux_sync(t, sizeof(*t));
	if (r->next == UX_TRBS - 1) {
		t++;
		*t = (struct ux_trb){ux_pa(r->trb), 0, UX_TYPE(6) | 2 | r->cycle};
		ux_sync(t, sizeof(*t));
		r->next = 0;
		r->cycle ^= 1;
	}
}

static void
ux_doorbell(unsigned slot, unsigned target)
{
	ux_write(ux_db + slot * 4, target);
}

/* Take the next event off the ring, if there is one. */
static bool
ux_event(uint32_t *status, uint32_t *flags)
{
	struct ux_trb *t = &ux.event[ux_evt];
	ux_sync(t, sizeof(*t));
	uint32_t f = t->flags;
	if ((f & 1) != ux_ccs) {
		return false;
	}
	/* (it may have come between the sync and the look: the whole of it from memory, not half from before) */
	ux_sync(t, sizeof(*t));
	*status = t->status;
	*flags = t->flags;
	if (++ux_evt == UX_TRBS) {
		ux_evt = 0;
		ux_ccs ^= 1;
	}
	ux_ptr(ux_ir + 24, ux_pa(&ux.event[ux_evt]) | 8);
	return true;
}

/*
 * Events nobody waits for: port changes, the keyboard's interrupt transfers (kept for the
 * keyboard thread), and late transfer events of the hub or keyboard. True if consumed.
 */
static bool
ux_event_async(uint32_t status, uint32_t flags, unsigned waiting_slot)
{
	unsigned type = (flags >> 10) & 63, slot = flags >> 24;
	if (type == 34) {
		return true;
	}
	if (type == 32 && ux_kslot && slot == ux_kslot && ((flags >> 16) & 31) == ux_kdci) {
		ux_kdone = true;
		ux_kat = mach_absolute_time();
		ux_kcode = status >> 24;
		ux_klen = status & 0xffffff;
		return true;
	}
	return type == 32 && slot != ux_slot && slot != waiting_slot;
}

/*
 * Wait for a command's completion (target 0) or a transfer's on slot/target. A failure is fatal
 * for the disk (fatal: no more transfers at all); the keyboard's are not.
 */
static bool
ux_wait_event(unsigned slot, unsigned target, bool fatal, unsigned *slot_out)
{
	for (unsigned i = 0; i < 500000; i++) {
		uint32_t status, flags;
		if (!ux_event(&status, &flags)) {
			if (i > 32) {
				delay(10);
			}
			continue;
		}
		if (ux_event_async(status, flags, slot)) {
			if (ux_kdone && ux_fair) {
				uk_deliver();   /* (the stick may take a second over a write) */
			}
			continue;
		}
		uint32_t code = status >> 24, type = (flags >> 10) & 63;
		if (type != (target ? 32U : 33U) || code != 1 ||
		    (target && (((flags >> 16) & 31) != target || flags >> 24 != slot))) {
			printf("usbroot: event type %u code %u ep %u flags %x\n", type, code, target, flags);
			if (fatal) {
				ux_failed = true;
			}
			return false;
		}
		if (slot_out) {
			*slot_out = flags >> 24;
		}
		return true;
	}
	printf("usbroot: event timeout ep %u status %x\n", target, ux_read(ux_op + 4));
	if (fatal) {
		ux_failed = true;
	}
	return false;
}

/* A command (endpoint 0) or a transfer on the stick's endpoint. */
static bool
ux_submit(unsigned endpoint, unsigned *slot)
{
	if (ux_failed) {
		return false;
	}
	ux_doorbell(endpoint ? ux_slot : 0, endpoint);
	return ux_wait_event(endpoint ? ux_slot : 0, endpoint, true, slot);
}

/* A control transfer on slot's endpoint 0 through ring r. IN data lands in ux.desc. */
static bool
ux_ctl(unsigned slot, struct ux_ring *r, bool fatal, uint8_t type, uint8_t request, uint16_t value,
    uint16_t index, unsigned length)
{
	if (ux_failed) {
		return false;
	}
	uint64_t setup = type | ((uint64_t)request << 8) | ((uint64_t)value << 16) |
	    ((uint64_t)index << 32) | ((uint64_t)length << 48);
	ux_queue(r, setup, 8, UX_TYPE(2) | 64 | (length ? 3U << 16 : 0));
	if (length) {
		ux_sync(ux.desc, length);
		ux_queue(r, ux_pa(ux.desc), length, UX_TYPE(3) | (1U << 16));
	}
	ux_queue(r, 0, 0, UX_TYPE(4) | UX_IOC | (length ? 0 : 1U << 16));
	ux_doorbell(slot, 1);
	if (!ux_wait_event(slot, 1, fatal, NULL)) {
		return false;
	}
	if (length) {
		ux_sync(ux.desc, length);
	}
	return true;
}

/* Standard requests to the stick: IN when there is data. */
static bool
ux_control(uint8_t request, uint16_t value, unsigned length)
{
	return ux_ctl(ux_slot, &ux.control, true, length ? 0x80 : 0, request, value, 0, length);
}

static void
ux_endpoint(uint32_t *ctx, unsigned type, unsigned packet, struct ux_ring *ring)
{
	ctx[1] = (packet << 16) | (type << 3) | 6;
	ctx[2] = (uint32_t)ux_ring_start(ring);
	ctx[4] = packet;
}

static bool
ux_enumerate(bool simulated)
{
	uint64_t base = ux_pa(&ux);
	if (!base || base + sizeof(ux) > (1U << 30) ||
	    ux_pa(&ux.bounce[sizeof(ux.bounce) - 1]) != base + sizeof(ux) - 1) {
		printf("usbroot: DMA region outside low RAM\n");
		return false;
	}
	ux_data = ux.bounce + ((-ux_pa(ux.bounce)) & 65535);
	ux_sync(&ux, sizeof(ux));
	if (!simulated && !ux_pcie()) {
		printf("usbroot: PCIe initialization failed\n");
		return false;
	}
	vm_offset_t cap = ml_io_map(0x600000000ULL, 65536);
	if (!cap) {
		return false;
	}
	uint32_t version = ux_read(cap), params = ux_read(cap + 4);
	uint32_t hcs2 = ux_read(cap + 8);
	unsigned stride = ux_stride = (ux_read(cap + 16) & 4) ? 16 : 8;
	unsigned scratch = ((hcs2 >> 27) & 31) | ((hcs2 >> 16) & 0x3e0);
	printf("usbroot: xHCI %x ports %u scratch %u\n", version, params >> 24, scratch);
	if ((version >> 16) < 0x96 || (version >> 16) > 0x120 || scratch > 32 ||
	    (ux_read(cap + 20) & ~3U) > 0xf000 || (ux_read(cap + 24) & ~31U) > 0xf000) {
		return false;
	}
	ux_op = cap + (version & 255);
	ux_db = cap + (ux_read(cap + 20) & ~3U);
	ux_ir = cap + (ux_read(cap + 24) & ~31U) + 32;
	ux_write(ux_op, 0);
	if (!ux_wait(ux_op + 4, 1, 1)) {
		return false;
	}
	ux_write(ux_op, 2);
	delay(1000);
	if (!ux_wait(ux_op, 2, 0) || !ux_wait(ux_op + 4, 2048, 0) ||
	    !(ux_read(ux_op + 8) & 1)) {
		return false;
	}
	if (scratch) {
		ux.dcbaa[0] = ux_pa(ux.scratch);
		for (unsigned i = 0; i < scratch; i++) {
			ux.scratch[i] = ux_pa(ux.pages[i]);
		}
	}
	ux.dcbaa[1] = ux_pa(ux.output);
	ux.erst[0] = ux_pa(ux.event);
	ux.erst[1] = UX_TRBS;
	ux_ccs = 1;
	ux_sync(&ux, sizeof(ux));
	ux_write(ux_op + 56, MIN(params & 255, 4U));   /* slots: the stick, a hub, a keyboard, one spare */
	ux_ptr(ux_op + 48, ux_pa(ux.dcbaa));
	ux_ptr(ux_op + 24, ux_ring_start(&ux.cmd));
	ux_write(ux_ir + 8, 1);
	ux_ptr(ux_ir + 24, ux_pa(ux.event));
	ux_ptr(ux_ir + 16, ux_pa(ux.erst));
	ux_write(ux_op, 1);
	if (!ux_wait(ux_op + 4, 1, 0)) {
		return false;
	}
	unsigned port = 0, speed = 0;
	for (unsigned i = 1; i <= params >> 24; i++) {
		ux_write(ux_op + 0x400 + (i - 1) * 16, 1U << 9);
	}
	for (unsigned attempt = 0; attempt < 300 && !port; attempt++) {
		delay(10000);
		for (unsigned i = 1; i <= params >> 24; i++) {
			uint32_t ps = ux_read(ux_op + 0x400 + (i - 1) * 16);
			if ((ps & 3) == 3 && ((ps >> 10) & 15) == 4) {
				port = i;
				speed = 4;
				break;
			}
		}
	}
	if (!port) {
		printf("usbroot: no SuperSpeed drive; use a USB 3 stick in a blue port\n");
		return false;
	}
	printf("usbroot: SuperSpeed port %u\n", port);
	ux_ports = params >> 24;
	ux_dport = port;
	ux_queue(&ux.cmd, 0, 0, UX_TYPE(9));
	if (!ux_submit(0, &ux_slot) || ux_slot != 1) {
		return false;
	}
	uint32_t *slot = &ux.input[stride];
	ux.input[1] = 3;
	slot[0] = (1U << 27) | (speed << 20);
	slot[1] = port << 16;
	ux_endpoint(slot + stride, 4, 512, &ux.control);
	ux_sync(ux.input, sizeof(ux.input));
	ux_queue(&ux.cmd, ux_pa(ux.input), 0, UX_TYPE(11) | (ux_slot << 24));
	if (!ux_submit(0, NULL) || !ux_control(6, 0x100, 18) ||
	    !ux_control(6, 0x200, 9)) {
		return false;
	}
	unsigned total = ux.desc[2] | (ux.desc[3] << 8);
	if (total < 9 || total > sizeof(ux.desc) || !ux_control(6, 0x200, total)) {
		return false;
	}
	bool storage = false;
	for (unsigned i = 0; i + 2 <= total;) {
		uint8_t *d = &ux.desc[i];
		if (d[0] < 2 || d[0] > total - i) {
			return false;
		}
		if (d[1] == 4 && d[0] >= 9) {
			if (storage) {
				break;
			}
			storage = d[3] == 0 && d[5] == 8 && d[6] == 6 && d[7] == 0x50;
		}
		if (storage && d[1] == 5 && d[0] >= 7 && (d[3] & 3) == 2 &&
		    (d[2] & 15) && d[4] == 0 && d[5] == 4) {
			unsigned ep = (d[2] & 15) * 2;
			if (d[2] & 128) {
				ux_in = ep + 1;
			} else {
				ux_out = ep;
			}
		}
		i += d[0];
	}
	if (!ux_in || !ux_out || !ux_control(9, ux.desc[5], 0)) {
		printf("usbroot: need bulk-only mass storage\n");
		return false;
	}
	bzero(ux.input, sizeof(ux.input));
	ux.input[1] = 1 | (1U << ux_in) | (1U << ux_out);
	slot[0] = (MAX(ux_in, ux_out) << 27) | (speed << 20);
	slot[1] = port << 16;
	ux_endpoint(slot + stride * ux_in, 6, 1024, &ux.rx);
	ux_endpoint(slot + stride * ux_out, 2, 1024, &ux.tx);
	ux_sync(ux.input, sizeof(ux.input));
	ux_queue(&ux.cmd, ux_pa(ux.input), 0, UX_TYPE(12) | (ux_slot << 24));
	return ux_submit(0, NULL);
}

static bool
ux_bulk(bool in, void *data, unsigned n)
{
	ux_sync(data, n);
	ux_queue(in ? &ux.rx : &ux.tx, ux_pa(data), n, UX_TYPE(1) | UX_IOC);
	if (!ux_submit(in ? ux_in : ux_out, NULL)) {
		return false;
	}
	if (in) {
		ux_sync(data, n);
	}
	return true;
}

/* SCSI transparent commands, LUN 0. No device writes until MBR and HFS checks pass. */
static int
ux_scsi(uint8_t op, uint32_t lba, unsigned n)
{
	bool in = op != 0x2a;
	uint32_t header[] = {0x43425355, ++ux_tag, n};
	bzero(ux.cbw, sizeof(ux.cbw));
	memcpy(ux.cbw, header, sizeof(header));
	ux.cbw[12] = in ? 128 : 0;
	ux.cbw[14] = op < 0x20 ? 6 : 10;
	uint8_t *cmd = ux.cbw + 15;
	cmd[0] = op;
	if (op == 0x28 || op == 0x2a) {
		cmd[2] = lba >> 24;
		cmd[3] = lba >> 16;
		cmd[4] = lba >> 8;
		cmd[5] = lba;
		cmd[8] = n / SD_SECTOR;
	} else if (op == 3 || op == 0x12) {
		cmd[4] = n;
	}
	if (!ux_bulk(false, ux.cbw, 31) || (n && !ux_bulk(in, ux_data, n)) ||
	    !ux_bulk(true, ux.csw, 13)) {
		return EIO;
	}
	uint32_t result[3];
	memcpy(result, ux.csw, sizeof(result));
	if (result[0] != 0x53425355 || result[1] != ux_tag || ux.csw[12] > 1) {
		ux_failed = true;
		return EIO;
	}
	if (ux.csw[12] == 1) {
		return EAGAIN;
	}
	return result[2] ? EIO : 0;
}

static uint32_t
ux_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3];
}

static int
ux_init(bool simulated)
{
	printf("usbroot: starting %s\n", simulated ? "QEMU xHCI" : "BCM2711 VL805");
	if (!ux_enumerate(simulated) || ux_scsi(0x12, 0, 36) || (ux_data[0] & 31) != 0) {
		return ENXIO;
	}
	for (unsigned tries = 0; ; tries++) {
		int ret = ux_scsi(0, 0, 0);
		if (!ret) {
			break;
		}
		if (tries >= 29 || ret != EAGAIN || ux_scsi(3, 0, 18)) {
			return EIO;
		}
		delay(100000);
	}
	if (ux_scsi(0x25, 0, 8) || ux_be32(ux_data + 4) != SD_SECTOR) {
		return EIO;
	}
	uint64_t capacity = (uint64_t)ux_be32(ux_data) + 1;
	if (ux_scsi(0x28, 0, 512)) {
		return EIO;
	}
	uint32_t magic, start, count;
	memcpy(&magic, ux_data + 440, 4);
	memcpy(&start, ux_data + 470, 4);
	memcpy(&count, ux_data + 474, 4);
	if (magic != UX_SIGNATURE || ux_data[510] != 0x55 || ux_data[511] != 0xaa ||
	    ux_data[466] != 0xaf || start != UX_ROOT_LBA || !count ||
	    (uint64_t)start + count > capacity || ux_scsi(0x28, start + 2, 512) ||
	    ux_data[0] != 'H' || ux_data[1] != 'X' ||
	    (uint64_t)ux_be32(ux_data + 40) * ux_be32(ux_data + 44) != (uint64_t)count * 512) {
		printf("usbroot: no matching RPUX HFSX partition\n");
		return ENXIO;
	}
	sd_sectors = count;
	ux_active = true;
	printf("usbroot: HFSX at LBA %u, %u sectors\n", start, count);
	return 0;
}

/* Some removable media do not implement SYNCHRONIZE CACHE. Only accept
 * ILLEGAL REQUEST (unsupported opcode) in that case. */
static int
ux_flush(void)
{
	int err = ux_scsi(0x35, 0, 0);
	if (err == EAGAIN && !ux_scsi(3, 0, 18) &&
	    (ux_data[2] & 15) == 5 && ux_data[12] == 0x20) {
		return 0;
	}
	return err ? EIO : 0;
}

static int
ux_xfer(bool read, uint64_t lba, unsigned count, void *buf)
{
	uint8_t *ptr = buf;
	if (lba > sd_sectors || count > sd_sectors - lba) {
		return EINVAL;
	}
	while (count) {
		unsigned sectors = MIN(count, 128U);
		unsigned n = sectors * SD_SECTOR;
		if (!read) {
			static uint32_t slow = UINT32_MAX;      /* usbslow_us: as slow as a real stick, in QEMU */

			if (slow == UINT32_MAX && !PE_parse_boot_argn("usbslow_us", &slow, sizeof(slow))) {
				slow = 0;
			}
			if (slow != 0) {
				uint64_t until;

				clock_interval_to_deadline(slow, NSEC_PER_USEC, &until);
				while (mach_absolute_time() < until) {
					delay(10);
				}
			}
			memcpy(ux_data, ptr, n);
		}
		if (ux_scsi(read ? 0x28 : 0x2a, UX_ROOT_LBA + lba, n)) {
			printf("usbroot: %s failed at %llu\n", read ? "read" : "write", lba);
			return EIO;
		}
		if (read) {
			memcpy(ptr, ux_data, n);
		}
		lba += sectors;
		ptr += n;
		count -= sectors;
	}
	return 0;
}

#include "bcm_usb_hid.h"
#include "bcm_usb_kbd.h"
