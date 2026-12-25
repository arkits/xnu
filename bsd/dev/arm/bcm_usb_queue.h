/*
 * tvpi: the USB stick's writes, queued in memory. Included by bcm_sdhci.c.
 *
 * A small write takes a USB stick some 45 ms, now and then a second, and tvOS's services make dozens a second for minutes
 * after a start: the stick was busy 95% of the time, and what a program read (an app's launch, a shader of the window
 * server's) waited behind that. Here a write is done once it is copied into the queue. A thread takes the queue to the
 * stick when the screen has been still for a while, or when it gets full. A read sees the queue's data over the stick's.
 *
 * The order is kept, flushes (SYNCHRONIZE CACHE) included: what is on the stick is at every moment what would have been
 * there some time ago, so HFS's journal is worth as much as ever. A power cut loses the last writes, not the volume.
 *
 * boot-args: usbqueue=N, the queue's megabytes (0: none; 256 if not given); usbfair=0 (bcm_usb_root.h); usbslow_us=N, for QEMU: each write to the
 * stick takes that much longer.
 *
 * Locks: sd_lock (the stick), then uq_lock (the queue). An entry leaves the queue with both held, so a read that holds
 * sd_lock from its transfer to its look at the queue misses nothing.
 */
#define UQ_ENTRIES      65536U
#define UQ_BUCKETS      8192U
#define UQ_REGION       128U            /* sectors: an entry lies inside one such piece of the disk */
#define UQ_NONE         UINT32_MAX
#define UQ_STILL_NS     (5 * NSEC_PER_SEC)      /* no new frame for so long: the screen is still */
#define UQ_QUIET_NS     (2 * NSEC_PER_SEC)      /* no read for so long, */
#define UQ_OLD_NS       (180 * NSEC_PER_SEC)    /* or a write this old: to the stick */

struct uq_entry {
	uint64_t lba, at, since;        /* at: where its data is, counted in bytes since the start; since: when it came */
	uint32_t sectors, next;         /* sectors 0: a flush */
};

static LCK_GRP_DECLARE(uq_lck_grp, "bcm_usb_queue");
static LCK_MTX_DECLARE(uq_lock, &uq_lck_grp);
static struct uq_entry *uq_entry;
static uint8_t *uq_data;
static uint64_t uq_size;                /* 0: no queue */
static uint64_t uq_in, uq_out;          /* bytes in and out since the start */
static uint32_t uq_first, uq_count;     /* the entries: a ring */
static uint32_t uq_head[UQ_BUCKETS], uq_tail[UQ_BUCKETS];
static uint32_t uq_waiters;
static uint64_t uq_most;
static bool uq_dead, uq_urgent;
static uint64_t uq_read_at;             /* when the stick was last read */

/* When the window server last showed a frame (MiniIOMobileFramebuffer); tvpi_key_at (bcm_usb_kbd.h): the last key. */
uint64_t tvpi_frame_at;

static uint64_t
uq_now(void)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns;
}

static uint64_t
uq_ns(uint64_t at)
{
	uint64_t ns;

	absolutetime_to_nanoseconds(at, &ns);
	return ns;
}

static uint32_t
uq_bucket(uint64_t lba)
{
	return (uint32_t)(lba / UQ_REGION) % UQ_BUCKETS;
}

/* The oldest entry is out: called with uq_lock held (and sd_lock, if it was a write). */
static void
uq_retire(void)
{
	struct uq_entry *e = &uq_entry[uq_first];

	if (e->sectors != 0) {
		uint32_t b = uq_bucket(e->lba);

		assert(uq_head[b] == uq_first);
		uq_head[b] = e->next;
		if (e->next == UQ_NONE) {
			uq_tail[b] = UQ_NONE;
		}
		uq_out = e->at + (uint64_t)e->sectors * SD_SECTOR;
	}
	uq_first = (uq_first + 1) % UQ_ENTRIES;
	if (--uq_count == 0) {
		uq_out = uq_in;
	}
	if (uq_waiters != 0) {
		wakeup(&uq_waiters);
	}
}

/* Room for bytes in one piece and an entry; waits for it. With uq_lock held. False: the stick is gone. */
static bool
uq_room(uint32_t bytes)
{
	while (!uq_dead && !ux_failed) {
		uint64_t end = uq_size - uq_in % uq_size;
		uint64_t pad = end < bytes ? end : 0;

		if (uq_count < UQ_ENTRIES && uq_in + pad + bytes - uq_out <= uq_size) {
			uq_in += pad;
			return true;
		}
		uq_waiters++;
		wakeup(&uq_count);
		msleep(&uq_waiters, &uq_lock, PRIBIO, "usbqueue_room", &(struct timespec){ 1, 0 });
		uq_waiters--;
	}
	return false;
}

static int
uq_write(uint64_t lba, uint32_t sectors, const uint8_t *from)
{
	int err = 0;

	lck_mtx_lock(&uq_lock);
	while (sectors != 0) {
		uint32_t n = MIN(sectors, UQ_REGION - (uint32_t)(lba % UQ_REGION));
		uint32_t bytes = n * SD_SECTOR, i, b = uq_bucket(lba);

		if (!uq_room(bytes)) {
			err = EIO;
			break;
		}
		i = (uq_first + uq_count) % UQ_ENTRIES;
		uq_entry[i] = (struct uq_entry){ .lba = lba, .at = uq_in, .since = uq_now(), .sectors = n, .next = UQ_NONE };
		memcpy(uq_data + uq_in % uq_size, from, bytes);
		if (uq_tail[b] == UQ_NONE) {
			uq_head[b] = i;
		} else {
			uq_entry[uq_tail[b]].next = i;
		}
		uq_tail[b] = i;
		uq_in += bytes;
		uq_count++;
		uq_most = MAX(uq_most, uq_in - uq_out);
		lba += n;
		from += bytes;
		sectors -= n;
	}
	lck_mtx_unlock(&uq_lock);
	return err;
}

/* What the queue has of these sectors, oldest first, into to; true if that is all of them. With uq_lock held. */
static bool
uq_look(uint64_t lba, uint32_t sectors, uint8_t *to)
{
	bool all = true;

	while (sectors != 0) {
		uint32_t n = MIN(sectors, UQ_REGION - (uint32_t)(lba % UQ_REGION));
		uint64_t have[UQ_REGION / 64] = { 0 };
		uint32_t got = 0;

		for (uint32_t i = uq_head[uq_bucket(lba)]; i != UQ_NONE; i = uq_entry[i].next) {
			struct uq_entry *e = &uq_entry[i];
			uint64_t a = MAX(e->lba, lba), z = MIN(e->lba + e->sectors, lba + n);

			if (a >= z) {
				continue;
			}
			memcpy(to + (a - lba) * SD_SECTOR, uq_data + e->at % uq_size + (a - e->lba) * SD_SECTOR,
			    (z - a) * SD_SECTOR);
			for (uint64_t s = a - lba; s < z - lba; s++) {
				have[s / 64] |= 1ULL << (s % 64);
			}
		}
		for (unsigned k = 0; k < UQ_REGION / 64; k++) {
			got += (uint32_t)__builtin_popcountll(have[k]);
		}
		all = all && got == n;
		lba += n;
		to += n * SD_SECTOR;
		sectors -= n;
	}
	return all;
}

/* A flush, in its place among the writes. */
static int
uq_flush(void)
{
	int err = 0;

	lck_mtx_lock(&uq_lock);
	if (uq_count != 0 && uq_entry[(uq_first + uq_count - 1) % UQ_ENTRIES].sectors == 0) {
		/* the newest is one already */
	} else if (uq_room(0)) {
		uq_entry[(uq_first + uq_count) % UQ_ENTRIES] = (struct uq_entry){ .since = uq_now(), .next = UQ_NONE };
		uq_count++;
	} else {
		err = EIO;
	}
	lck_mtx_unlock(&uq_lock);
	return err;
}

/* The machine is going down: the queue is to be on the stick before the caller goes on. */
static void
uq_drain(void)
{
	lck_mtx_lock(&uq_lock);
	uq_urgent = true;
	while (uq_count != 0 && !uq_dead && !ux_failed) {
		uq_waiters++;
		wakeup(&uq_count);
		msleep(&uq_waiters, &uq_lock, PRIBIO, "usbqueue_drain", &(struct timespec){ 1, 0 });
		uq_waiters--;
	}
	lck_mtx_unlock(&uq_lock);
}

/* 0: not now; 1: a good time, if nobody else wants the stick; 2: whatever happens. */
static int
uq_time_to_write(void)
{
	uint64_t now = uq_now(), used = uq_in - uq_out, active;
	static bool full;

	if (uq_urgent || uq_waiters != 0) {
		return 2;
	}
	/* three quarters full: down to a half, whatever the screen does */
	full = used > uq_size / (full ? 2 : 4) * (full ? 1 : 3) || uq_count > UQ_ENTRIES / (full ? 2 : 4) * (full ? 1 : 3);
	if (full) {
		return 2;
	}
	/* (a key: what it asks for may have to be read from the stick before there is a new frame) */
	active = ux_fair ? MAX(tvpi_frame_at, tvpi_key_at) : tvpi_frame_at;
	/* (sums, not differences: a frame or a read may be newer than now) */
	return now > uq_ns(active) + UQ_STILL_NS &&
	       (now > uq_ns(uq_read_at) + UQ_QUIET_NS || now > uq_entry[uq_first].since + UQ_OLD_NS);
}

static void
uq_thread(__unused void *arg, __unused wait_result_t wr)
{
	uint64_t told = 0, writes = 0, gave_way = 0;
	int when;

	lck_mtx_lock(&uq_lock);
	for (;;) {
		uint64_t now = uq_now();

		if (now - told > 10 * NSEC_PER_SEC && (uq_count != 0 || writes != 0)) {
			printf("usbroot: queue: %u writes, %llu KB wait for the stick (%llu KB at most), %llu gone to it since%s\n",
			    uq_count, (uq_in - uq_out) >> 10, uq_most >> 10, writes,
			    uq_count == 0 ? ": everything is on the stick" : "");
			told = now;
			writes = 0;
		}
		if (uq_count == 0 || uq_dead || ux_failed || (when = uq_time_to_write()) == 0) {
			msleep(&uq_count, &uq_lock, PRIBIO, "usbqueue", &(struct timespec){ 0, 250 * NSEC_PER_MSEC });
			gave_way = 0;
			continue;
		}
		/* Reads and the keyboard first (ux_wanted), then this again: a read may have made it a bad time. If the
		 * queue has to go, at most 100 ms of theirs between two writes. */
		if (ux_fair && os_atomic_load(&ux_wanted, relaxed) != 0 &&
		    (when == 1 || gave_way == 0 || now < gave_way + 100 * NSEC_PER_MSEC)) {
			gave_way = gave_way != 0 ? gave_way : now;
			msleep(&uq_thread, &uq_lock, PRIBIO, "usbqueue_way", &(struct timespec){ 0, NSEC_PER_MSEC });
			continue;
		}
		gave_way = 0;

		/* The oldest, with those after it that go on where it ends, on the disk and in memory. Only this thread
		 * takes entries out, and nobody changes one: they can be read without the lock. */
		struct uq_entry *e = &uq_entry[uq_first];
		uint32_t n = 1, sectors = e->sectors;

		while (sectors != 0 && n < uq_count) {
			struct uq_entry *f = &uq_entry[(uq_first + n) % UQ_ENTRIES];

			if (f->sectors == 0 || f->lba != e->lba + sectors || sectors + f->sectors > UQ_REGION ||
			    f->at != e->at + (uint64_t)sectors * SD_SECTOR ||
			    f->at % uq_size != e->at % uq_size + (uint64_t)sectors * SD_SECTOR) {
				break;
			}
			sectors += f->sectors;
			n++;
		}
		lck_mtx_unlock(&uq_lock);

		int err = 0;
		lck_mtx_lock(&sd_lock);
		uint64_t began = mach_absolute_time(), us;
		for (unsigned tries = 0; tries < 3; tries++) {
			err = sectors != 0 ? ux_xfer(false, e->lba, sectors, uq_data + e->at % uq_size) : ux_flush();
			if (err == 0 || ux_failed) {
				break;
			}
		}
		absolutetime_to_nanoseconds(mach_absolute_time() - began, &us);
		us /= 1000;
		if (sectors != 0) {
			ux_note(false, sectors * SD_SECTOR, us);
		} else {
			ux_stat.flushes++;
			ux_stat.flush_us += us;
		}
		lck_mtx_lock(&uq_lock);
		if (err != 0) {
			/* Nothing after it may go to the stick: it stays as it was before this write. */
			printf("usbroot: queue: a write failed (%d): no more go to the stick\n", err);
			uq_dead = true;
			wakeup(&uq_waiters);
		} else {
			writes += n;
			while (n-- != 0) {
				uq_retire();
			}
		}
		lck_mtx_unlock(&sd_lock);
	}
}

static void
uq_start(void)
{
	uint32_t mb = 256;
	vm_offset_t data = 0, entries = 0;
	thread_t thread;

	(void)PE_parse_boot_argn("usbqueue", &mb, sizeof(mb));
	(void)PE_parse_boot_argn("usbfair", &ux_fair, sizeof(ux_fair));
	mb = MIN(mb, 1024);
	if (mb == 0) {
		return;
	}
	mb = MAX(mb, 4);
	if (kmem_alloc(kernel_map, &data, (vm_size_t)mb << 20, KMA_DATA, VM_KERN_MEMORY_FILE) != KERN_SUCCESS ||
	    kmem_alloc(kernel_map, &entries, round_page(UQ_ENTRIES * sizeof(struct uq_entry)), KMA_DATA,
	    VM_KERN_MEMORY_FILE) != KERN_SUCCESS) {
		printf("usbroot: queue: no memory\n");
		return;
	}
	uq_data = (uint8_t *)data;
	uq_entry = (struct uq_entry *)entries;
	memset(uq_head, 0xff, sizeof(uq_head));
	memset(uq_tail, 0xff, sizeof(uq_tail));
	if (kernel_thread_start(uq_thread, NULL, &thread) != KERN_SUCCESS) {
		return;
	}
	thread_deallocate(thread);
	uq_size = (uint64_t)mb << 20;
	printf("usbroot: queue: writes wait in %u MB of memory until the screen is still\n", mb);
}
