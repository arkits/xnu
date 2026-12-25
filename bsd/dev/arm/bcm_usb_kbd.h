/*
 * A USB keyboard for tvOS on the Pi 4, on the xHCI the root disk already drives (bcm_usb_root.h).
 *
 * On a Pi 4 every USB 2.0 and 1.1 device sits behind the VIA USB 2.0 hub inside the VL805 (only SuperSpeed
 * devices reach the controller's own ports), so a keyboard -- low or full speed -- is found by enumerating that
 * hub and addressed through its transaction translator. A keyboard on a root port works too (QEMU without a
 * hub). Any HID interface with keyboard or consumer keys will do: its report descriptor says where they are
 * (bcm_usb_hid.h), so an air-mouse remote's Back and Home (consumer keys) work as well as a keyboard's. A kernel
 * thread polls the interrupt endpoint. While a program holds /dev/tvpi-hid open (tvpi_keys.c; in tvOS that is
 * libtvpi) it gets each key going down and up. Otherwise the keys become the bytes a serial terminal sends, fed to
 * cons_cinput(), for the console's shell.
 *
 * Everything runs under sd_lock, which also serialises the disk. A keyboard that fails or goes away loses its
 * slot; the thread looks for one again every second. Nothing here can fail the disk (ux_failed).
 */
#include <sys/sysctl.h>

struct ux_dev {
	unsigned slot, speed, rootport, route, mps0;
	uint32_t sl[4];         /* the slot context as last given to the controller */
	struct ux_ring *ctl;    /* endpoint 0 */
	uint32_t *out;          /* device context */
};

static struct ux_dev uk_hub, uk_kbd;
static unsigned uk_hub_ports, uk_kbd_hubport, uk_mps;
static bool uk_hub_seen[16], uk_root_seen[32];
static uint8_t uk_prev[6];
static struct uh_layout uk_layout;      /* where the keyboard's keys are in its reports */
static struct uh_state uk_hstate;
static uint32_t uk_told[18];            /* the keys /dev/tvpi-hid's reader knows are down (page << 16 | usage) */
static unsigned uk_ntold;
static unsigned uk_rep_usage;           /* a held arrow, repeated */
static uint64_t uk_rep_at;
static int uk_chan;

#define UK_LOG(...) printf("usbkbd: " __VA_ARGS__)

static bool
uk_cmd(uint32_t flags, uint64_t addr, unsigned *slot_out)
{
	if (ux_failed) {
		return false;
	}
	ux_queue(&ux.cmd, addr, 0, flags);
	ux_doorbell(0, 0);
	return ux_wait_event(0, 0, false, slot_out);
}

static bool
uk_ctl(struct ux_dev *d, uint8_t type, uint8_t request, uint16_t value, uint16_t index, unsigned length)
{
	return ux_ctl(d->slot, d->ctl, false, type, request, value, index, length);
}

static void
uk_ring_reset(struct ux_ring *r)
{
	bzero(r->trb, sizeof(r->trb));
	r->next = 0;
	ux_sync(r->trb, sizeof(r->trb));
}

static void
uk_disable(struct ux_dev *d)
{
	if (!d->slot) {
		return;
	}
	if (d->slot == ux_kslot) {
		ux_kslot = ux_kdci = 0;
		ux_kdone = false;
	}
	(void)uk_cmd(UX_TYPE(10) | (d->slot << 24), 0, NULL);
	ux.dcbaa[d->slot] = 0;
	ux_sync(&ux.dcbaa[d->slot], sizeof(ux.dcbaa[0]));
	d->slot = 0;
}

/* Enable a slot and address the device on rootport/route; tt_slot/tt_port: the high-speed hub translating. */
static bool
uk_address(struct ux_dev *d, uint32_t *out, struct ux_ring *ctl, unsigned speed, unsigned rootport,
    unsigned route, unsigned tt_slot, unsigned tt_port)
{
	unsigned slot = 0;
	bzero(d, sizeof(*d));
	if (!uk_cmd(UX_TYPE(9), 0, &slot) || slot == 0 || slot >= 256) {
		UK_LOG("no slot\n");
		return false;
	}
	bzero(out, UX_PAGE);
	ux_sync(out, UX_PAGE);
	ux.dcbaa[slot] = ux_pa(out);
	ux_sync(&ux.dcbaa[slot], sizeof(ux.dcbaa[0]));
	d->slot = slot;
	d->speed = speed;
	d->rootport = rootport;
	d->route = route;
	d->ctl = ctl;
	d->out = out;
	d->mps0 = speed == 4 ? 512 : speed == 3 ? 64 : 8;
	d->sl[0] = route | (speed << 20) | (1U << 27);
	d->sl[1] = rootport << 16;
	d->sl[2] = tt_slot | (tt_port << 8);
	d->sl[3] = 0;
	uk_ring_reset(ctl);
	bzero(ux.input, sizeof(ux.input));
	ux.input[1] = 3;
	memcpy(&ux.input[ux_stride], d->sl, sizeof(d->sl));
	ux_endpoint(&ux.input[2 * ux_stride], 4, d->mps0, ctl);
	ux_sync(ux.input, sizeof(ux.input));
	if (!uk_cmd(UX_TYPE(11) | (slot << 24), ux_pa(ux.input), NULL)) {
		UK_LOG("address failed (port %u route %x speed %u)\n", rootport, route, speed);
		uk_disable(d);
		return false;
	}
	delay(10000);   /* SET_ADDRESS recovery */
	return true;
}

/* The device descriptor into dd, fixing a full-speed device's endpoint 0 packet size first. */
static bool
uk_device_descriptor(struct ux_dev *d, uint8_t dd[18])
{
	if (!uk_ctl(d, 0x80, 6, 0x100, 0, 8)) {
		return false;
	}
	unsigned mps = ux.desc[7];
	if (d->speed == 1 && mps != d->mps0 && (mps == 8 || mps == 16 || mps == 32 || mps == 64)) {
		bzero(ux.input, sizeof(ux.input));
		ux.input[1] = 2;
		ux.input[2 * ux_stride + 1] = (mps << 16) | (4 << 3) | 6;
		ux_sync(ux.input, sizeof(ux.input));
		if (!uk_cmd(UX_TYPE(13) | (d->slot << 24), ux_pa(ux.input), NULL)) {
			return false;
		}
		d->mps0 = mps;
	}
	if (!uk_ctl(d, 0x80, 6, 0x100, 0, 18)) {
		return false;
	}
	memcpy(dd, ux.desc, 18);
	return true;
}

/* Configuration descriptor into ux.desc; returns its length (0: failed). */
static unsigned
uk_config(struct ux_dev *d)
{
	if (!uk_ctl(d, 0x80, 6, 0x200, 0, 9)) {
		return 0;
	}
	unsigned total = ux.desc[2] | (ux.desc[3] << 8);
	if (total < 9 || total > sizeof(ux.desc) || !uk_ctl(d, 0x80, 6, 0x200, 0, total)) {
		return 0;
	}
	return total;
}

static void
uk_arm(void)
{
	ux_sync(ux.kreport, sizeof(ux.kreport));
	ux_queue(&ux.kint, ux_pa(ux.kreport), uk_mps, UX_TYPE(1) | UX_IOC | 4 /* ISP */);
	ux_doorbell(ux_kslot, ux_kdci);
}

/* A HID interface from the configuration descriptor. */
struct uk_hid {
	unsigned iface, sub, proto, ep, mps, interval, rdlen;
};

/* Where its keys are: from its report descriptor, else (a boot keyboard) the boot protocol. */
static bool
uk_hid_layout(struct ux_dev *d, const struct uk_hid *h)
{
	if (h->rdlen && h->rdlen <= sizeof(ux.desc) && uk_ctl(d, 0x81, 6, 0x2200, h->iface, h->rdlen) &&
	    uh_parse(ux.desc, h->rdlen, &uk_layout)) {
		return true;
	}
	if (h->sub == 1 && h->proto == 1) {
		if (!uk_ctl(d, 0x21, 0x0b, 0, h->iface, 0)) {   /* SET_PROTOCOL boot */
			UK_LOG("SET_PROTOCOL refused; reading its reports as boot reports\n");
		}
		uh_boot_layout(&uk_layout);
		return true;
	}
	return false;
}

/*
 * A keyboard, or a remote with keys? Any HID interface whose reports carry keyboard or consumer keys: boot
 * keyboards, and air-mouse remotes whose one interface mixes keyboard, consumer, mouse and system reports.
 * Then configure it and start its interrupt endpoint.
 */
static bool
uk_keyboard(struct ux_dev *d)
{
	unsigned total = uk_config(d);
	if (!total) {
		return false;
	}
	unsigned config = ux.desc[5], nc = 0;
	struct uk_hid c[4], *cur = NULL;
	for (unsigned i = 0; i + 2 <= total;) {
		const uint8_t *x = &ux.desc[i];
		if (x[0] < 2 || x[0] > total - i) {
			return false;
		}
		if (x[1] == 4 && x[0] >= 9) {
			cur = NULL;
			if (x[5] == 3 && x[3] == 0 && nc < 4) {         /* HID, alternate setting 0 */
				cur = &c[nc++];
				*cur = (struct uk_hid){ .iface = x[2], .sub = x[6], .proto = x[7] };
			}
		} else if (x[1] == 0x21 && x[0] >= 9 && cur && x[6] == 0x22) {
			cur->rdlen = x[7] | (x[8] << 8);
		} else if (x[1] == 5 && x[0] >= 7 && cur && !cur->ep && (x[2] & 0x80) && (x[3] & 3) == 3) {
			cur->ep = x[2] & 15;
			cur->mps = (x[4] | (x[5] << 8)) & 0x7ff;
			cur->interval = x[6];
		}
		i += x[0];
	}
	if (!nc || !uk_ctl(d, 0, 9, config, 0, 0)) {
		return false;
	}
	const struct uk_hid *h = NULL;
	for (unsigned pass = 0; pass < 2 && !h; pass++) {       /* keyboards (protocol 1) first */
		for (unsigned k = 0; k < nc && !h; k++) {
			if (c[k].ep && c[k].mps && (c[k].proto == 1) == (pass == 0) && uk_hid_layout(d, &c[k])) {
				h = &c[k];
			}
		}
	}
	if (!h) {
		(void)uk_config(d);     /* back into ux.desc for uk_describe */
		return false;
	}
	unsigned ep = h->ep, mps = h->mps, interval = h->interval;

	unsigned dci = ep * 2 + 1, ival;
	if (d->speed >= 3) {
		ival = interval ? MIN(interval - 1, 15U) : 0;
	} else {
		unsigned frames = MAX(interval, 1U) * 8;   /* 1 ms frames in 125 us units: 2^ival */
		for (ival = 0; (2U << ival) <= frames; ival++) {
		}
		ival = MIN(MAX(ival, 3U), 10U);
	}
	uk_ring_reset(&ux.kint);
	bzero(ux.input, sizeof(ux.input));
	ux.input[1] = 1 | (1U << dci);
	d->sl[0] = (d->sl[0] & ~(31U << 27)) | (dci << 27);
	memcpy(&ux.input[ux_stride], d->sl, sizeof(d->sl));
	uint32_t *ctx = &ux.input[(1 + dci) * ux_stride];
	ctx[0] = ival << 16;
	ctx[1] = (mps << 16) | (7 << 3) | 6;
	ctx[2] = (uint32_t)ux_ring_start(&ux.kint);
	ctx[4] = (mps << 16) | mps;
	ux_sync(ux.input, sizeof(ux.input));
	if (!uk_cmd(UX_TYPE(12) | (d->slot << 24), ux_pa(ux.input), NULL)) {
		UK_LOG("configure endpoint failed\n");
		return false;
	}
	uk_mps = MIN(mps, (unsigned)sizeof(ux.kreport));
	bzero(uk_prev, sizeof(uk_prev));
	uk_rep_usage = 0;
	ux_kslot = d->slot;
	ux_kdci = dci;
	ux_kdone = false;
	uk_arm();
	bzero(&uk_hstate, sizeof(uk_hstate));
	UK_LOG("keyboard on port %u%s (slot %u, endpoint %u, %s speed, interface %u: keys in report %u%s, consumer keys %s)\n",
	    d->rootport, d->route ? " behind the hub" : "", d->slot, ep,
	    d->speed == 2 ? "low" : d->speed == 1 ? "full" : "high", h->iface,
	    uk_layout.keys.id, uk_layout.keys.present ? "" : " (none)", uk_layout.cons.present ? "yes" : "no");
	return true;
}

/* A USB 2.0 hub: configure it, tell the controller, power its ports. */
static bool
uk_hub_setup(struct ux_dev *h, const uint8_t dd[18])
{
	unsigned total = uk_config(h);
	if (!total || !uk_ctl(h, 0, 9, ux.desc[5], 0, 0) || !uk_ctl(h, 0xa0, 6, 0x2900, 0, 9)) {
		return false;
	}
	unsigned ports = MIN((unsigned)ux.desc[2], 15U), chars = ux.desc[3] | (ux.desc[4] << 8);
	unsigned settle = ux.desc[5] * 2 + 100;
	h->sl[0] |= (1U << 26) | (h->speed == 3 && dd[6] == 2 ? 1U << 25 : 0);
	h->sl[1] |= ports << 24;
	if (h->speed == 3) {
		h->sl[2] |= ((chars >> 5) & 3) << 16;
	}
	bzero(ux.input, sizeof(ux.input));
	ux.input[1] = 1;
	memcpy(&ux.input[ux_stride], h->sl, sizeof(h->sl));
	ux_sync(ux.input, sizeof(ux.input));
	if (!uk_cmd(UX_TYPE(12) | (h->slot << 24), ux_pa(ux.input), NULL)) {
		return false;
	}
	for (unsigned p = 1; p <= ports; p++) {
		(void)uk_ctl(h, 0x23, 3, 8, p, 0);       /* SET_FEATURE PORT_POWER */
	}
	delay(settle * 1000);
	uk_hub_ports = ports;
	bzero(uk_hub_seen, sizeof(uk_hub_seen));
	UK_LOG("%s-speed hub on port %u, %u ports\n", h->speed == 3 ? "high" : "full", h->rootport, ports);
	return true;
}

static bool
uk_hub_status(unsigned p, uint32_t *st)
{
	if (!uk_ctl(&uk_hub, 0xa3, 0, 0, p, 4)) {
		return false;
	}
	*st = ux.desc[0] | (ux.desc[1] << 8) | (ux.desc[2] << 16) | ((uint32_t)ux.desc[3] << 24);
	return true;
}

/* Why a device was not taken: its IDs and interfaces (ux.desc still holds its configuration). */
static void
uk_describe(const char *where, unsigned n, const uint8_t dd[18])
{
	UK_LOG("%s %u: %04x:%04x class %u, not a boot keyboard\n", where, n, dd[8] | (dd[9] << 8),
	    dd[10] | (dd[11] << 8), dd[4]);
	if (ux.desc[1] != 2) {
		return;
	}
	unsigned total = MIN((unsigned)(ux.desc[2] | (ux.desc[3] << 8)), (unsigned)sizeof(ux.desc));
	for (unsigned i = 0; i + 2 <= total && ux.desc[i] >= 2; i += ux.desc[i]) {
		const uint8_t *x = &ux.desc[i];
		if (x[1] == 4 && x[0] >= 9) {
			UK_LOG("  interface %u: class %u/%u/%u, %u endpoints\n", x[2], x[5], x[6], x[7], x[4]);
		} else if (x[1] == 5 && x[0] >= 7) {
			UK_LOG("    endpoint %02x type %u size %u interval %u\n", x[2], x[3] & 3,
			    (x[4] | (x[5] << 8)) & 0x7ff, x[6]);
		}
	}
}

/* Reset hub port p and address what is there; a keyboard becomes uk_kbd. */
static void
uk_hub_port(unsigned p)
{
	uint32_t st = 0;
	if (!uk_ctl(&uk_hub, 0x23, 3, 4, p, 0)) {       /* SET_FEATURE PORT_RESET */
		return;
	}
	for (unsigned i = 0; i < 50; i++) {
		delay(10000);
		if (!uk_hub_status(p, &st)) {
			return;
		}
		if ((st & (1U << 20)) && !(st & (1U << 4))) {
			break;
		}
	}
	(void)uk_ctl(&uk_hub, 0x23, 1, 20, p, 0);      /* CLEAR_FEATURE C_PORT_RESET */
	(void)uk_ctl(&uk_hub, 0x23, 1, 16, p, 0);      /* C_PORT_CONNECTION */
	if ((st & 3) != 3) {
		return;
	}
	delay(20000);
	unsigned speed = (st & (1U << 9)) ? 2 : (st & (1U << 10)) ? 3 : 1;
	bool tt = uk_hub.speed == 3 && speed < 3;
	struct ux_dev d;
	uint8_t dd[18];
	if (!uk_address(&d, ux.kout[1], &ux.kctl, speed, uk_hub.rootport, uk_hub.route | p,
	    tt ? uk_hub.slot : 0, tt ? p : 0)) {
		return;
	}
	if (!uk_device_descriptor(&d, dd)) {
		UK_LOG("hub port %u: no device descriptor\n", p);
	} else if (uk_keyboard(&d)) {
		uk_kbd = d;
		uk_kbd_hubport = p;
		return;
	} else {
		uk_describe("hub port", p, dd);
	}
	uk_disable(&d);
}

static uint32_t
uk_portsc(unsigned i)
{
	return ux_read(ux_op + 0x400 + (i - 1) * 16);
}

/* Write PORTSC without disturbing it: no RW1C bits, no PED (which would disable the port). */
static void
uk_portsc_write(unsigned i, uint32_t ps, uint32_t set)
{
	uint32_t keep = (ps & ((1U << 0) | (1U << 3) | (15U << 10) | (1U << 30))) |
	    (ps & ((15U << 5) | (1U << 9) | (3U << 14) | (7U << 25)));
	ux_write(ux_op + 0x400 + (i - 1) * 16, keep | set);
}

/* A device on a USB 2.0 root port: the hub (then its ports) or a keyboard. */
static void
uk_root_port(unsigned i)
{
	uint32_t ps = uk_portsc(i);
	if (!(ps & 2)) {
		uk_portsc_write(i, ps, 1U << 4);                /* PR */
		for (unsigned t = 0; t < 50 && !(uk_portsc(i) & (1U << 21)); t++) {
			delay(10000);
		}
		ps = uk_portsc(i);
		uk_portsc_write(i, ps, (1U << 21) | (1U << 17)); /* clear PRC, CSC */
		ps = uk_portsc(i);
		if (!(ps & 2)) {
			return;
		}
		delay(20000);
	}
	unsigned speed = (ps >> 10) & 15;
	struct ux_dev d;
	uint8_t dd[18];
	if (speed < 1 || speed > 3 || !uk_address(&d, ux.kout[0], &ux.hctl, speed, i, 0, 0, 0)) {
		return;
	}
	if (uk_device_descriptor(&d, dd)) {
		if (dd[4] == 9) {
			if (uk_hub_setup(&d, dd)) {
				uk_hub = d;
				return;
			}
			UK_LOG("root port %u: hub setup failed\n", i);
		} else if (uk_keyboard(&d)) {
			uk_kbd = d;
			uk_kbd_hubport = 0;
			return;
		} else {
			uk_describe("root port", i, dd);
		}
	} else {
		UK_LOG("root port %u: no device descriptor\n", i);
	}
	uk_disable(&d);
}

/* Look for a keyboard: on the hub's ports if there is a hub, else on the root ports. */
static void
uk_scan(void)
{
	if (uk_hub.slot) {
		for (unsigned p = 1; p <= uk_hub_ports && !uk_kbd.slot; p++) {
			uint32_t st;
			if (!uk_hub_status(p, &st)) {
				UK_LOG("hub stopped answering\n");
				uk_disable(&uk_hub);
				return;
			}
			if (st & (1U << 16)) {
				(void)uk_ctl(&uk_hub, 0x23, 1, 16, p, 0);
				uk_hub_seen[p] = false;
			}
			if (!(st & 1)) {
				uk_hub_seen[p] = false;
			} else if (!uk_hub_seen[p]) {
				uk_hub_seen[p] = true;
				uk_hub_port(p);
			}
		}
		return;
	}
	for (unsigned i = 1; i <= ux_ports && i < 32 && !uk_hub.slot && !uk_kbd.slot; i++) {
		if (i == ux_dport) {
			continue;
		}
		uint32_t ps = uk_portsc(i);
		if (ps & (1U << 17)) {
			uk_portsc_write(i, ps, 1U << 17);
			uk_root_seen[i] = false;
		}
		if (!(ps & 1)) {
			uk_root_seen[i] = false;
		} else if (!uk_root_seen[i] && ((ps >> 10) & 15) != 4) {
			uk_root_seen[i] = true;
			uk_root_port(i);
		}
	}
}

/* Still there? A keyboard behind the hub that was unplugged shows as a connection change. */
static void
uk_check_present(void)
{
	uint32_t st;
	if (uk_kbd_hubport && uk_hub.slot && uk_hub_status(uk_kbd_hubport, &st) &&
	    (!(st & 1) || (st & (1U << 16)))) {
		UK_LOG("keyboard unplugged\n");
		uk_disable(&uk_kbd);
		uk_hub_seen[uk_kbd_hubport] = false;
	} else if (!uk_kbd_hubport && !(uk_portsc(uk_kbd.rootport) & 1)) {
		UK_LOG("keyboard unplugged\n");
		uk_disable(&uk_kbd);
		uk_root_seen[uk_kbd.rootport] = false;
	}
}

/* Usages 0x04-0x38 as a US keyboard types them. */
static const char uk_plain[] = "abcdefghijklmnopqrstuvwxyz1234567890\r\033\x7f\t -=[]\\#;'`,./";
static const char uk_shift[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()\r\033\x7f\t _+{}|~:\"~<>?";

static unsigned
uk_key(unsigned usage, bool shift, char *out, unsigned room)
{
	const char *seq = NULL;
	char one[2] = {0, 0};
	switch (usage) {
	case 0x4f: seq = "\033[C"; break;
	case 0x50: seq = "\033[D"; break;
	case 0x51: seq = "\033[B"; break;
	case 0x52: seq = "\033[A"; break;
	case 0x58: seq = "\r"; break;           /* keypad Enter */
	case 0x4a: seq = "h"; break;            /* Home: the tvOS Home button */
	case 0x65: seq = "m"; break;            /* Application (a remote's Menu button): Menu */
	default:
		if (usage >= 0x04 && usage <= 0x38) {
			one[0] = (shift ? uk_shift : uk_plain)[usage - 4];
			seq = one;
		}
	}
	unsigned n = 0;
	for (; seq && seq[n] && n < room; n++) {
		out[n] = seq[n];
	}
	return n;
}

static uint64_t
uk_ms(unsigned ms)
{
	uint64_t t;
	nanoseconds_to_absolutetime((uint64_t)ms * NSEC_PER_MSEC, &t);
	return t;
}

static bool
uk_is_arrow(unsigned usage)
{
	return usage >= 0x4f && usage <= 0x52;
}

/* A boot report: the bytes for keys newly down. */
static unsigned
uk_report(const uint8_t *r, unsigned len, char *out, unsigned room)
{
	if (len < 3 || r[2] == 1) {             /* short, or phantom state (too many keys) */
		return 0;
	}
	uint8_t now[6] = {0};
	memcpy(now, r + 2, MIN(len - 2, 6U));
	bool shift = (r[0] & 0x22) != 0;
	unsigned n = 0;
	for (unsigned i = 0; i < 6; i++) {
		unsigned u = now[i];
		bool was = false;
		for (unsigned j = 0; j < 6; j++) {
			was |= u && uk_prev[j] == u;
		}
		if (u && !was) {
			n += uk_key(u, shift, out + n, room - n);
			if (uk_is_arrow(u)) {
				uk_rep_usage = u;
				uk_rep_at = mach_absolute_time() + uk_ms(400);
			}
		}
	}
	if (uk_rep_usage) {
		bool held = false;
		for (unsigned i = 0; i < 6; i++) {
			held |= now[i] == uk_rep_usage;
		}
		if (!held) {
			uk_rep_usage = 0;
		}
	}
	memcpy(uk_prev, now, sizeof(uk_prev));
	return n;
}

extern bool tvpi_hid_event(uint32_t page_usage, bool down);

/* Tell /dev/tvpi-hid's reader what changed: first what went up. False: nobody reads it. */
static bool
uk_tell(const uint32_t *now, unsigned n)
{
	static const uint32_t none;     /* page 0: only asks whether there is a reader */
	if (!tvpi_hid_event(none, false)) {
		uk_ntold = 0;
		return false;
	}
	for (unsigned up = 0; up < 2; up++) {
		const uint32_t *a = up ? now : uk_told, *b = up ? uk_told : now;
		unsigned na = up ? n : uk_ntold, nb = up ? uk_ntold : n;
		for (unsigned i = 0; i < na; i++) {
			bool both = false;
			for (unsigned j = 0; j < nb; j++) {
				both |= a[i] == b[j];
			}
			if (!both) {
				(void)tvpi_hid_event(a[i], up != 0);
			}
		}
	}
	memcpy(uk_told, now, n * sizeof(now[0]));
	uk_ntold = n;
	return true;
}

/* Under sd_lock: the report that has come, and the next request. False: it says nothing of keys. */
static bool
uk_take(uint8_t boot[8])
{
	unsigned len = uk_mps > ux_klen ? uk_mps - ux_klen : 0;
	uint8_t r[sizeof(ux.kreport)];
	uint64_t ns;

	ux_kdone = false;
	tvpi_key_at = mach_absolute_time();
	absolutetime_to_nanoseconds(tvpi_key_at - ux_kat, &ns);
	ux_stat.key_most = MAX(ux_stat.key_most, ns / 1000);
	ux_sync(ux.kreport, sizeof(ux.kreport));
	memcpy(r, ux.kreport, sizeof(r));
	uk_arm();
	return uh_report(&uk_layout, &uk_hstate, r, MIN(len, (unsigned)sizeof(r)), boot);
}

/*
 * Under sd_lock, from inside a wait for the stick: a key goes to tvOS at once. What is not for tvOS (the console's
 * keys, a keyboard that stopped) stays for the keyboard's thread.
 */
static void
uk_deliver(void)
{
	uint8_t boot[8];
	uint32_t down[18];

	if ((ux_kcode != 1 && ux_kcode != 13) || !tvpi_hid_event(0, false)) {
		return;
	}
	if (uk_take(boot) && uk_tell(down, uh_down(&uk_hstate, down))) {
		uk_rep_usage = 0;
		memcpy(uk_prev, boot + 2, sizeof(uk_prev));
	}
}

/* Under sd_lock: take a finished report, if any, and send the next request. */
static unsigned
uk_poll(char *out, unsigned room)
{
	uint32_t status, flags;
	while (ux_event(&status, &flags)) {
		if (!ux_event_async(status, flags, 0)) {
			UK_LOG("stray event type %u code %u\n", (flags >> 10) & 63, status >> 24);
		}
	}
	if (!ux_kdone) {
		return 0;
	}
	if (ux_kcode != 1 && ux_kcode != 13) {
		ux_kdone = false;
		UK_LOG("keyboard stopped (completion code %u)\n", ux_kcode);
		uk_disable(&uk_kbd);
		if (uk_kbd_hubport) {
			uk_hub_seen[uk_kbd_hubport] = false;
		} else {
			uk_root_seen[uk_kbd.rootport] = false;
		}
		return 0;
	}
	uint8_t boot[8];
	if (!uk_take(boot)) {
		return 0;
	}
	uint32_t down[18];
	if (uk_tell(down, uh_down(&uk_hstate, down))) {
		uk_rep_usage = 0;
		memcpy(uk_prev, boot + 2, sizeof(uk_prev));
		return 0;
	}
	return uk_report(boot, sizeof(boot), out, room);
}

/* A held arrow again, 400 ms after it went down and then every 150 ms. */
static unsigned
uk_repeat(char *out, unsigned room)
{
	if (!uk_rep_usage || !ux_kslot || mach_absolute_time() < uk_rep_at) {
		return 0;
	}
	uk_rep_at = mach_absolute_time() + uk_ms(150);
	return uk_key(uk_rep_usage, false, out, room);
}

/*
 * Every 10 s on the serial console: what the firmware says about the ARM clock (set, measured, maximum),
 * throttling (bit 0 under-voltage, 1 frequency capped, 2 throttled, 3 soft temperature limit; bits 16-19 the
 * same since boot) and temperature; the clock this CPU actually runs at, from its cycle counter; and how many
 * traps per second user crypto code cost and how many instructions they emulated (sleh.c).
 */
extern uint64_t bcm2711_crypto_traps, bcm2711_crypto_instrs;
static uint64_t uk_perf_at, uk_perf_traps, uk_perf_instrs;
/* (as osfmk/arm64/bcm2711_crypto_emu.h has it) */
#define UK_CE_PIDS 1024
extern struct uk_ce_by_pid {
	int pid;
	uint64_t traps;
	uint64_t pc;
} bcm2711_crypto_by_pid[UK_CE_PIDS] __asm__("_bcm2711_crypto_by_pid");
static uint64_t uk_ce_before[UK_CE_PIDS];

/* the three processes that trapped most in the last 10 s, with the address of one of their traps */
static void
uk_ce_report(uint64_t total)
{
	int top[3] = { -1, -1, -1 };
	static uint64_t delta[UK_CE_PIDS];	/* (8 KiB: not on the stack; one caller, every 10 s) */

	for (int i = 0; i < UK_CE_PIDS; i++) {
		uint64_t now = *(volatile uint64_t *)&bcm2711_crypto_by_pid[i].traps;
		delta[i] = now - uk_ce_before[i];
		uk_ce_before[i] = now;
		for (int k = 0; k < 3; k++) {
			if (delta[i] != 0 && (top[k] < 0 || delta[i] > delta[top[k]])) {
				for (int m = 2; m > k; m--) {
					top[m] = top[m - 1];
				}
				top[k] = i;
				break;
			}
		}
	}
	if (top[0] < 0 || total < 1000) {
		return;
	}
	char line[300];
	int n = snprintf(line, sizeof(line), "pi: crypto traps by process:");
	for (int k = 0; k < 3 && top[k] >= 0 && n < (int)sizeof(line); k++) {
		char name[32] = "?";
		int pid = bcm2711_crypto_by_pid[top[k]].pid;
		proc_name(pid, name, sizeof(name));
		n += snprintf(line + n, sizeof(line) - (size_t)n, " %s[%d] %llu%% (at %#llx less the slide);", name, pid,
		    delta[top[k]] * 100 / total, bcm2711_crypto_by_pid[top[k]].pc);
	}
	printf("%s\n", line);
}

static bool
uk_fw_get(uint32_t tag, uint32_t id, unsigned word, uint32_t *val)
{
	lck_mtx_lock(&ux_mail_lock);
	bzero(ux.mail, sizeof(ux.mail));
	ux.mail[0] = 8 * 4;
	ux.mail[2] = tag;
	ux.mail[3] = 8;
	ux.mail[5] = id;
	bool ok = ux_mbox() && ux.mail[1] == 0x80000000U && (ux.mail[4] & 0x80000000U);
	if (ok) {
		*val = ux.mail[word];
	}
	lck_mtx_unlock(&ux_mail_lock);
	return ok;
}

static unsigned
uk_cpu_mhz(void)
{
	boolean_t istate = ml_set_interrupts_enabled(FALSE);
	uint64_t pmcr, c0, c1, t0, t1;
	__asm__ volatile ("mrs %0, PMCR_EL0" : "=r"(pmcr));
	__asm__ volatile ("msr PMCR_EL0, %0\n msr PMCNTENSET_EL0, %1\n isb" :: "r"(pmcr | 1 | (1ULL << 6)), "r"(1ULL << 31));
	t0 = mach_absolute_time();
	__asm__ volatile ("isb\n mrs %0, PMCCNTR_EL0" : "=r"(c0));
	uint64_t end = t0 + uk_ms(2);
	while ((t1 = mach_absolute_time()) < end) {
	}
	__asm__ volatile ("isb\n mrs %0, PMCCNTR_EL0" : "=r"(c1));
	ml_set_interrupts_enabled(istate);
	uint64_t ns;
	absolutetime_to_nanoseconds(t1 - t0, &ns);
	return ns ? (unsigned)((c1 - c0) * 1000 / ns) : 0;
}

/*
 * The same figures for user space (DebugTV's Sensors page), as "name=value" with a space between: sysctl
 * kern.tvpi_board. Empty until the first report. temp_mc is in thousandths of a degree C, throttled in hex.
 */
static char uk_board[200];
SYSCTL_STRING(_kern, OID_AUTO, tvpi_board, CTLFLAG_RD | CTLFLAG_LOCKED, uk_board, sizeof(uk_board),
    "the Raspberry Pi's clock, temperature and throttling, every 10 s");

static void
uk_perf_report(void)
{
	uint64_t now = mach_absolute_time();
	if (now < uk_perf_at) {
		return;
	}
	uint64_t traps = *(volatile uint64_t *)&bcm2711_crypto_traps;
	uint64_t instrs = *(volatile uint64_t *)&bcm2711_crypto_instrs;
	uint32_t set = 0, measured = 0, max = 0, throttled = ~0U, temp = 0;
	(void)uk_fw_get(0x00030002, 3, 6, &set);
	(void)uk_fw_get(0x00030047, 3, 6, &measured);
	(void)uk_fw_get(0x00030004, 3, 6, &max);
	(void)uk_fw_get(0x00030046, 0, 5, &throttled);
	(void)uk_fw_get(0x00030006, 0, 6, &temp);
	/*
	 * The firmware runs the ARM at its maximum only for the first minute or so, then drops to the rate last set:
	 * 600 MHz, until an OS asks for more (Linux's cpufreq does). Ask for the maximum, as Linux does at full load.
	 * The firmware still caps it on under-voltage or heat (the throttled bits).
	 */
	if (max && (set != max || !uk_perf_at)) {
		lck_mtx_lock(&ux_mail_lock);
		bzero(ux.mail, sizeof(ux.mail));
		ux.mail[0] = 9 * 4;
		ux.mail[2] = 0x00038002;                /* SET_CLOCK_RATE */
		ux.mail[3] = 12;
		ux.mail[5] = 3;                         /* ARM */
		ux.mail[6] = max;
		ux.mail[7] = 0;                         /* skip_setting_turbo: no */
		bool ok = ux_mbox() && ux.mail[1] == 0x80000000U;
		uint32_t now_hz = ok ? ux.mail[6] : 0;
		lck_mtx_unlock(&ux_mail_lock);
		printf("pi: ARM clock set to %u MHz: %s (now %u MHz)\n", max / 1000000, ok ? "ok" : "failed",
		    now_hz / 1000000);
		(void)uk_fw_get(0x00030002, 3, 6, &set);
	}
	if (!uk_perf_at) {
		uint64_t sctlr, mair;
		__asm__ volatile ("mrs %0, SCTLR_EL1" : "=r"(sctlr));
		__asm__ volatile ("mrs %0, MAIR_EL1" : "=r"(mair));
		printf("pi: SCTLR_EL1 %llx (D-cache %s, I-cache %s), MAIR_EL1 %llx\n", sctlr,
		    (sctlr & 4) ? "on" : "OFF", (sctlr & 4096) ? "on" : "OFF", mair);
	}
	unsigned cpu_mhz = uk_cpu_mhz();
	uint64_t traps_s = uk_perf_at ? (traps - uk_perf_traps) / 10 : 0;
	uint64_t instrs_s = uk_perf_at ? (instrs - uk_perf_instrs) / 10 : 0;
	printf("pi: ARM clock %u MHz (firmware measured %u, max %u), CPU cycles %u MHz, %u.%u C, throttled %x, "
	    "crypto traps %llu/s for %llu instructions/s\n", set / 1000000, measured / 1000000, max / 1000000, cpu_mhz, temp / 1000,
	    (temp % 1000) / 100, throttled, traps_s, instrs_s);
	snprintf(uk_board, sizeof(uk_board), "clock_mhz=%u measured_mhz=%u max_mhz=%u cpu_mhz=%u temp_mc=%u throttled=%x "
	    "crypto_traps=%llu crypto_instrs=%llu", set / 1000000, measured / 1000000, max / 1000000, cpu_mhz, temp, throttled,
	    traps_s, instrs_s);
	if (uk_perf_at) {
		uk_ce_report(traps - uk_perf_traps);
	}
	uk_perf_traps = traps;
	uk_perf_instrs = instrs;
	uk_perf_at = now + uk_ms(10000);
}

#include "bcm_pi_mem.h"

extern void cons_cinput(char ch);

static void
uk_thread(__unused void *arg, __unused wait_result_t wr)
{
	uint64_t next_check = 0;
	for (;;) {
		char keys[64];
		unsigned n = 0;
		UX_LOCK_FIRST();
		if (ux_active && !ux_failed) {
			uint64_t now = mach_absolute_time();
			if (ux_kslot) {
				n = uk_poll(keys, sizeof(keys));
				n += uk_repeat(keys + n, sizeof(keys) - n);
			}
			uk_perf_report();
			if (now >= next_check) {
				if (ux_kslot) {
					uk_check_present();
				} else {
					if (uk_ntold) {
						(void)uk_tell(uk_told, 0);      /* unplugged with keys down */
					}
					uk_scan();
				}
				next_check = mach_absolute_time() + uk_ms(1000);
			}
		}
		lck_mtx_unlock(&sd_lock);
		for (unsigned i = 0; i < n; i++) {
			cons_cinput(keys[i]);
		}
		pm_report();
		(void)tsleep(&uk_chan, PZERO, "usbkbd", 1);
	}
}

/* After the root disk is up: look for a keyboard from now on. */
static void
ux_kbd_start(void)
{
	thread_t thread;
	if (kernel_thread_start(uk_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
}
