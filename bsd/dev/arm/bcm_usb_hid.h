/*
 * HID report descriptors, as much as a TV needs: where a device's keyboard keys, modifier bits and consumer
 * ("media") keys sit in its input reports. Boot keyboards are the simple case; air-mouse remotes and combo
 * receivers put several reports (keyboard, consumer control, mouse, system control) on one interface, each
 * starting with a report ID. Back and Home on such a remote are consumer usages (AC Back 0x224, AC Home 0x223),
 * not keyboard keys.
 *
 * Plain C with no kernel dependencies, so tools/usbhid-test can run it on the host against real descriptors.
 */

struct uh_field {
	uint8_t id;             /* report ID (0: the device uses none) */
	uint8_t bits;           /* per entry */
	uint8_t count;
	bool present;
	uint16_t off;           /* bit offset after the report ID byte */
};

struct uh_layout {
	bool ids;               /* reports start with an ID byte */
	struct uh_field mods;   /* keyboard page 0xe0-0xe7, one bit each */
	struct uh_field keys;   /* keyboard page array: the keys down */
	struct uh_field cons;   /* consumer page array: the consumer keys down */
};

/* A boot keyboard's report: modifiers, a reserved byte, six keys. */
static void
uh_boot_layout(struct uh_layout *l)
{
	bzero(l, sizeof(*l));
	l->mods = (struct uh_field){ .bits = 1, .count = 8, .present = true, .off = 0 };
	l->keys = (struct uh_field){ .bits = 8, .count = 6, .present = true, .off = 16 };
}

/* Parse a report descriptor; false when it has neither keyboard keys nor consumer keys. */
static bool
uh_parse(const uint8_t *rd, unsigned len, struct uh_layout *l)
{
	uint16_t off[256];
	unsigned page = 0, size = 0, count = 0, id = 0, umin = 0, usage = 0;
	bool have_usage = false;
	bzero(l, sizeof(*l));
	bzero(off, sizeof(off));
	for (unsigned i = 0; i < len;) {
		unsigned b = rd[i];
		if (b == 0xfe) {                        /* long item */
			if (i + 2 >= len) {
				break;
			}
			i += 3 + rd[i + 1];
			continue;
		}
		unsigned sz = (b & 3) == 3 ? 4 : (b & 3);
		if (i + 1 + sz > len) {
			break;
		}
		uint32_t v = 0;
		for (unsigned k = 0; k < sz; k++) {
			v |= (uint32_t)rd[i + 1 + k] << (8 * k);
		}
		i += 1 + sz;
		switch (b & 0xfc) {
		case 0x04: page = v; break;             /* Usage Page */
		case 0x74: size = v; break;             /* Report Size */
		case 0x94: count = v; break;            /* Report Count */
		case 0x84: id = v & 255; l->ids = true; break;
		case 0x08:                              /* Usage */
			if (!have_usage) {
				usage = sz == 4 ? (v & 0xffff) : v;
				have_usage = true;
			}
			break;
		case 0x18: umin = sz == 4 ? (v & 0xffff) : v; break;
		case 0x80: {                            /* Input */
			bool constant = v & 1, var = v & 2;
			unsigned first = umin ? umin : usage;
			struct uh_field f = { .id = (uint8_t)id, .bits = (uint8_t)MIN(size, 255U),
				              .count = (uint8_t)MIN(count, 255U), .present = true, .off = off[id] };
			if (!constant && page == 7 && var && size == 1 && first == 0xe0 && !l->mods.present) {
				l->mods = f;
			} else if (!constant && page == 7 && !var && size == 8 && !l->keys.present) {
				l->keys = f;
			} else if (!constant && page == 0x0c && !var && (size == 8 || size == 16) && !l->cons.present) {
				l->cons = f;
			}
			off[id] = (uint16_t)(off[id] + size * count);
			umin = usage = 0;               /* a main item ends the local items */
			have_usage = false;
			break;
		}
		case 0x90: case 0xb0: case 0xa0: case 0xc0:
			umin = usage = 0;
			have_usage = false;
			break;
		default:
			break;
		}
	}
	return l->keys.present || l->cons.present;
}

static unsigned
uh_bits(const uint8_t *d, unsigned len, unsigned off, unsigned bits)
{
	unsigned v = 0;
	for (unsigned k = 0; k < bits; k++, off++) {
		if (off / 8 < len && (d[off / 8] >> (off % 8)) & 1) {
			v |= 1U << k;
		}
	}
	return v;
}

/* A consumer key as the keyboard key that does the same thing on tvOS (0: none). */
static uint8_t
uh_consumer_key(unsigned u)
{
	switch (u) {
	case 0x223: return 0x4a;        /* AC Home: Home */
	case 0x224: return 0x29;        /* AC Back: Escape, the Menu (back) button */
	case 0x040: return 0x65;        /* Menu */
	case 0x041: return 0x28;        /* Menu Pick: select */
	case 0x042: return 0x52;        /* Menu Up */
	case 0x043: return 0x51;        /* Menu Down */
	case 0x044: return 0x50;        /* Menu Left */
	case 0x045: return 0x4f;        /* Menu Right */
	case 0x0cd: return 0x2c;        /* Play/Pause: space */
	case 0x0b0: return 0x2c;        /* Play */
	default: return 0;
	}
}

/* Keyboard and consumer keys down, kept apart because they come in different reports. */
struct uh_state {
	uint8_t mods, keys[6];
	uint16_t cons[4];
};

/*
 * One input report: update the state, then write it as a boot report (modifiers, 0, six keys) with the
 * consumer keys turned into keyboard keys. False when the report changes nothing we track (a mouse report)
 * or reports phantom state.
 */
static bool
uh_report(const struct uh_layout *l, struct uh_state *s, const uint8_t *r, unsigned len, uint8_t boot[8])
{
	unsigned id = 0;
	if (l->ids) {
		if (len < 1) {
			return false;
		}
		id = r[0];
		r++;
		len--;
	}
	bool used = false;
	if (l->keys.present && l->keys.id == id) {
		uint8_t k[6] = {0};
		for (unsigned i = 0, n = 0; i < l->keys.count && n < 6; i++) {
			unsigned u = uh_bits(r, len, l->keys.off + i * 8, 8);
			if (u == 1) {
				return false;           /* ErrorRollOver: too many keys */
			}
			if (u) {
				k[n++] = (uint8_t)u;
			}
		}
		memcpy(s->keys, k, sizeof(k));
		used = true;
	}
	if (l->mods.present && l->mods.id == id) {
		s->mods = (uint8_t)uh_bits(r, len, l->mods.off, MIN(l->mods.count, 8U));
		used = true;
	}
	if (l->cons.present && l->cons.id == id) {
		uint16_t c[4] = {0};
		for (unsigned i = 0, n = 0; i < l->cons.count && n < 4; i++) {
			uint16_t k = (uint16_t)uh_bits(r, len, l->cons.off + i * l->cons.bits, l->cons.bits);
			if (k) {
				c[n++] = k;
			}
		}
		memcpy(s->cons, c, sizeof(c));
		used = true;
	}
	if (!used) {
		return false;
	}
	bzero(boot, 8);
	boot[0] = s->mods;
	unsigned n = 0;
	for (unsigned i = 0; i < 6 && s->keys[i]; i++) {
		boot[2 + n++] = s->keys[i];
	}
	for (unsigned i = 0; i < 4 && s->cons[i] && n < 6; i++) {
		uint8_t k = uh_consumer_key(s->cons[i]);
		if (k) {
			boot[2 + n++] = k;
		}
	}
	return true;
}

/* The keys down in s, as usage page << 16 | usage; returns how many (at most 18). */
static unsigned
uh_down(const struct uh_state *s, uint32_t out[18])
{
	unsigned n = 0;
	for (unsigned i = 0; i < 8; i++) {
		if (s->mods & (1U << i)) {
			out[n++] = 0x70000 | (0xe0 + i);
		}
	}
	for (unsigned i = 0; i < 6 && s->keys[i]; i++) {
		out[n++] = 0x70000 | s->keys[i];
	}
	for (unsigned i = 0; i < 4 && s->cons[i]; i++) {
		out[n++] = 0xc0000 | s->cons[i];
	}
	return n;
}
