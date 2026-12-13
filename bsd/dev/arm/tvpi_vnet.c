/*
 * tvpi_vnet.c -- en0 on a virtio-net device, for tvOS under QEMU raspi4b.
 *
 * QEMU does not model the Pi 4's GENET Ethernet. rpi-xnu's QEMU (scripts/build-qemu.sh,
 * patches/qemu-raspi-*.patch) puts a virtio-mmio slot (virtio 1.0) where GENET would be,
 * 0xFD580000, and `-device virtio-net-device,netdev=...` fills it. This driver finds it there and
 * attaches it as an Ethernet interface with the BSD interface KPI.
 *
 * It polls: a kernel thread looks at the receive and transmit rings every millisecond (vnet_poll_us),
 * so no interrupt has to be routed through the BCM2711 interrupt controller. Rings and buffers are
 * static, in the kernel's data, which is physically contiguous.
 *
 * Unless boot-arg vnet_ip=0, the interface is given QEMU user networking's address, 10.0.2.15/24,
 * and a default route through 10.0.2.2, once it is attached.
 *
 * Boot-args:
 *   vnet=0            don't look for the device
 *   vnet_base=0x...   the virtio-mmio slot's physical address (default 0xFD580000)
 *   vnet_ip=0         leave the interface unconfigured
 *   vnet_poll_us=N    how often to look at the rings (default 1000)
 *   vnet_trace=N      log the first N frames each way
 */

#include <pexpert/arm64/board_config.h>
#if defined(ARM64_BOARD_CONFIG_BCM2711)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/kpi_socket.h>
#include <sys/kpi_mbuf.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/if_dl.h>
#include <net/if_types.h>
#include <net/ethernet.h>
#include <net/if_ether.h>
#include <net/ether_if_module.h>
#include <net/kpi_interface.h>
#include <net/route.h>
#include <net/bpf.h>
#include <netinet/in.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);

/* virtio-mmio, version 2 */
#define VM_MAGIC        0x000
#define VM_VERSION      0x004
#define VM_DEVICE_ID    0x008
#define VM_DEV_FEAT     0x010
#define VM_DEV_FEAT_SEL 0x014
#define VM_DRV_FEAT     0x020
#define VM_DRV_FEAT_SEL 0x024
#define VM_QUEUE_SEL    0x030
#define VM_QUEUE_MAX    0x034
#define VM_QUEUE_NUM    0x038
#define VM_QUEUE_READY  0x044
#define VM_QUEUE_NOTIFY 0x050
#define VM_INT_STATUS   0x060
#define VM_INT_ACK      0x064
#define VM_STATUS       0x070
#define VM_DESC_LO      0x080
#define VM_DESC_HI      0x084
#define VM_AVAIL_LO     0x090
#define VM_AVAIL_HI     0x094
#define VM_USED_LO      0x0a0
#define VM_USED_HI      0x0a4
#define VM_CONFIG       0x100

#define ST_ACK          1
#define ST_DRIVER       2
#define ST_DRIVER_OK    4
#define ST_FEATURES_OK  8

#define F_NET_MAC       (1u << 5)       /* word 0 */
#define F_VERSION_1     (1u << 0)       /* word 1 (bit 32) */

#define QN              64              /* descriptors a queue */
#define BUFSZ           2048
#define HDR             12              /* struct virtio_net_hdr with num_buffers (VERSION_1) */
#define RXQ             0
#define TXQ             1

#define VD_NEXT         1
#define VD_WRITE        2

struct vdesc {
	uint64_t addr;
	uint32_t len;
	uint16_t flags;
	uint16_t next;
};
struct vavail {
	uint16_t flags;
	uint16_t idx;
	uint16_t ring[QN];
	uint16_t used_event;
};
struct vused_elem {
	uint32_t id;
	uint32_t len;
};
struct vused {
	uint16_t flags;
	uint16_t idx;
	struct vused_elem ring[QN];
	uint16_t avail_event;
};

struct vqueue {
	struct vdesc desc[QN] __attribute__((aligned(4096)));
	struct vavail avail __attribute__((aligned(4096)));
	struct vused used __attribute__((aligned(4096)));
	uint8_t buf[QN][BUFSZ] __attribute__((aligned(4096)));
	uint16_t last_used;     /* the used ring's entries looked at */
	uint16_t free_count;    /* transmit: descriptors free */
	uint16_t free_head;     /* transmit: a list through desc[].next */
};

static struct vqueue vq[2] __attribute__((aligned(16384)));
static vm_offset_t vbase;
static ifnet_t vnet_ifp;
static uint8_t vnet_mac[ETHER_ADDR_LEN];
static uint32_t vnet_poll_us = 1000;
static uint32_t vnet_trace;
static uint32_t vnet_rx_count, vnet_tx_count, vnet_tx_drops;

static LCK_GRP_DECLARE(vnet_lck_grp, "tvpi_vnet");
static LCK_MTX_DECLARE(vnet_tx_lock, &vnet_lck_grp);

static inline uint32_t
vr(uint32_t off)
{
	return *(volatile uint32_t *)(vbase + off);
}

static inline void
vw(uint32_t off, uint32_t v)
{
	*(volatile uint32_t *)(vbase + off) = v;
}

static inline void
vnet_barrier(void)
{
	__asm__ volatile ("dmb sy" ::: "memory");
}

static void
vq_setup(int q, bool device_writes)
{
	struct vqueue *v = &vq[q];

	vw(VM_QUEUE_SEL, q);
	uint32_t max = vr(VM_QUEUE_MAX);
	if (max < QN) {
		printf("tvpi_vnet: queue %d holds only %u\n", q, max);
	}
	vw(VM_QUEUE_NUM, QN);
	for (int i = 0; i < QN; i++) {
		v->desc[i].addr = kvtophys((vm_offset_t)v->buf[i]);
		v->desc[i].len = BUFSZ;
		v->desc[i].flags = device_writes ? VD_WRITE : 0;
		v->desc[i].next = (uint16_t)(i + 1);
	}
	v->last_used = 0;
	if (device_writes) {
		/* every buffer goes to the device, for frames to come */
		for (int i = 0; i < QN; i++) {
			v->avail.ring[i] = (uint16_t)i;
		}
		v->avail.idx = QN;
	} else {
		v->avail.idx = 0;
		v->free_head = 0;
		v->free_count = QN;
	}
	vnet_barrier();
	uint64_t d = kvtophys((vm_offset_t)&v->desc), a = kvtophys((vm_offset_t)&v->avail), u = kvtophys((vm_offset_t)&v->used);
	vw(VM_DESC_LO, (uint32_t)d);
	vw(VM_DESC_HI, (uint32_t)(d >> 32));
	vw(VM_AVAIL_LO, (uint32_t)a);
	vw(VM_AVAIL_HI, (uint32_t)(a >> 32));
	vw(VM_USED_LO, (uint32_t)u);
	vw(VM_USED_HI, (uint32_t)(u >> 32));
	vw(VM_QUEUE_READY, 1);
}

/* Transmit buffers the device has finished with go back on the free list. Under vnet_tx_lock. */
static void
vnet_tx_reclaim(void)
{
	struct vqueue *v = &vq[TXQ];

	vnet_barrier();
	while (v->last_used != *(volatile uint16_t *)&v->used.idx) {
		uint16_t id = (uint16_t)v->used.ring[v->last_used % QN].id;

		v->desc[id].next = v->free_head;
		v->free_head = id;
		v->free_count++;
		v->last_used++;
	}
}

static errno_t
vnet_output(ifnet_t ifp, mbuf_t m)
{
	struct vqueue *v = &vq[TXQ];
	size_t len = mbuf_pkthdr_len(m);

	if (len > BUFSZ - HDR) {
		vnet_tx_drops++;
		mbuf_freem(m);
		return EMSGSIZE;
	}
	lck_mtx_lock(&vnet_tx_lock);
	if (v->free_count == 0) {
		vnet_tx_reclaim();
	}
	if (v->free_count == 0) {
		lck_mtx_unlock(&vnet_tx_lock);
		vnet_tx_drops++;
		ifnet_stat_increment_out(ifp, 0, 0, 1);
		mbuf_freem(m);
		return ENOBUFS;
	}
	uint16_t id = v->free_head;
	v->free_head = v->desc[id].next;
	v->free_count--;

	bzero(v->buf[id], HDR);
	mbuf_copydata(m, 0, len, v->buf[id] + HDR);
	v->desc[id].len = (uint32_t)(len + HDR);
	v->desc[id].flags = 0;
	v->avail.ring[v->avail.idx % QN] = id;
	vnet_barrier();
	v->avail.idx++;
	vnet_barrier();
	vw(VM_QUEUE_NOTIFY, TXQ);
	vnet_tx_count++;
	lck_mtx_unlock(&vnet_tx_lock);

	if (vnet_trace && vnet_tx_count <= vnet_trace) {
		const uint8_t *f = v->buf[id] + HDR;
		printf("tvpi_vnet: tx %zu bytes, type 0x%02x%02x to %02x:%02x:%02x:%02x:%02x:%02x\n", len, f[12], f[13],
		    f[0], f[1], f[2], f[3], f[4], f[5]);
	}
	if (ifp->if_bpf != NULL) {
		bpf_tap_out(ifp, DLT_EN10MB, m, NULL, 0);
	}
	ifnet_stat_increment_out(ifp, 1, (uint32_t)len, 0);
	mbuf_freem(m);
	return 0;
}

/* Frames the device has written: up the stack, and the buffers back to the device. */
static void
vnet_rx_poll(void)
{
	struct vqueue *v = &vq[RXQ];
	int given = 0;

	vnet_barrier();
	while (v->last_used != *(volatile uint16_t *)&v->used.idx) {
		struct vused_elem e = v->used.ring[v->last_used % QN];
		uint32_t id = e.id % QN;
		mbuf_t m = NULL;

		v->last_used++;
		if (e.len > HDR + ETHER_HDR_LEN && e.len <= BUFSZ &&
		    mbuf_gethdr(MBUF_DONTWAIT, MBUF_TYPE_DATA, &m) == 0) {
			if (mbuf_mclget(MBUF_DONTWAIT, MBUF_TYPE_DATA, &m) == 0 && (mbuf_flags(m) & MBUF_EXT)) {
				size_t len = e.len - HDR;
				uint8_t *data = mbuf_data(m);

				memcpy(data, v->buf[id] + HDR, len);
				mbuf_setlen(m, len);
				mbuf_pkthdr_setlen(m, len);
				mbuf_pkthdr_setrcvif(m, vnet_ifp);
				mbuf_pkthdr_setheader(m, data);
				vnet_rx_count++;
				if (vnet_trace && vnet_rx_count <= vnet_trace) {
					printf("tvpi_vnet: rx %zu bytes, type 0x%02x%02x from %02x:%02x:%02x:%02x:%02x:%02x\n", len,
					    data[12], data[13], data[6], data[7], data[8], data[9], data[10], data[11]);
				}
				if (vnet_ifp->if_bpf != NULL) {
					bpf_tap_in(vnet_ifp, DLT_EN10MB, m, NULL, 0);
				}
				mbuf_adj(m, ETHER_HDR_LEN);
				struct ifnet_stat_increment_param stats = { .packets_in = 1, .bytes_in = (uint32_t)len };
				ifnet_input(vnet_ifp, m, &stats);
				m = NULL;
			}
			if (m != NULL) {
				mbuf_freem(m);
			}
		}
		v->avail.ring[v->avail.idx % QN] = (uint16_t)id;
		vnet_barrier();
		v->avail.idx++;
		given++;
	}
	if (given) {
		vnet_barrier();
		vw(VM_QUEUE_NOTIFY, RXQ);
	}
}

static errno_t
vnet_ioctl(ifnet_t ifp, unsigned long cmd, void *data)
{
	struct ifreq *ifr = (struct ifreq *)data;

	switch (cmd) {
	case SIOCSIFADDR:
		ifnet_set_flags(ifp, IFF_UP, IFF_UP);
		return 0;
	case SIOCSIFFLAGS:
		ifnet_set_flags(ifp, (ifnet_flags(ifp) & IFF_UP) ? IFF_RUNNING : 0, IFF_RUNNING);
		return 0;
	case SIOCSIFMTU:
		if (ifr->ifr_mtu < 68 || ifr->ifr_mtu > ETHERMTU) {
			return EINVAL;
		}
		return ifnet_set_mtu(ifp, ifr->ifr_mtu);
	case SIOCGIFDEVMTU:
		ifr->ifr_devmtu.ifdm_current = ifnet_mtu(ifp);
		ifr->ifr_devmtu.ifdm_min = 68;
		ifr->ifr_devmtu.ifdm_max = ETHERMTU;
		return 0;
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		return 0;
	default:
		return EOPNOTSUPP;
	}
}

static void
vnet_detach(__unused ifnet_t ifp)
{
}

static void
sin_set(struct sockaddr_in *sin, uint32_t addr)
{
	bzero(sin, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = htonl(addr);
}

/* QEMU user networking's numbers: 10.0.2.15/24, the gateway 10.0.2.2. */
static void
vnet_configure(void)
{
	socket_t so = NULL;
	struct ifaliasreq ifra;
	int err;

	if (sock_socket(PF_INET, SOCK_DGRAM, 0, NULL, NULL, &so) != 0) {
		printf("tvpi_vnet: no socket to configure en0 with\n");
		return;
	}
	bzero(&ifra, sizeof(ifra));
	snprintf(ifra.ifra_name, sizeof(ifra.ifra_name), "%s%u", ifnet_name(vnet_ifp), ifnet_unit(vnet_ifp));
	sin_set((struct sockaddr_in *)&ifra.ifra_addr, 0x0a00020f);
	sin_set((struct sockaddr_in *)&ifra.ifra_mask, 0xffffff00);
	sin_set((struct sockaddr_in *)&ifra.ifra_broadaddr, 0x0a0002ff);
	err = sock_ioctl(so, SIOCAIFADDR, &ifra);
	sock_close(so);
	if (err) {
		printf("tvpi_vnet: SIOCAIFADDR: %d\n", err);
		return;
	}

	/* the default route, as route(8) would add it */
	struct {
		struct rt_msghdr hdr;
		struct sockaddr_in dst, gw, mask;
	} msg;
	bzero(&msg, sizeof(msg));
	msg.hdr.rtm_msglen = sizeof(msg);
	msg.hdr.rtm_version = RTM_VERSION;
	msg.hdr.rtm_type = RTM_ADD;
	msg.hdr.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC;
	msg.hdr.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
	msg.hdr.rtm_seq = 1;
	sin_set(&msg.dst, 0);
	sin_set(&msg.gw, 0x0a000202);
	sin_set(&msg.mask, 0);
	if (sock_socket(PF_ROUTE, SOCK_RAW, 0, NULL, NULL, &so) != 0) {
		printf("tvpi_vnet: no routing socket\n");
		return;
	}
	struct iovec iov = { .iov_base = &msg, .iov_len = sizeof(msg) };
	struct msghdr mh;
	size_t sent = 0;
	bzero(&mh, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	err = sock_send(so, &mh, 0, &sent);
	sock_close(so);
	printf("tvpi_vnet: %s%u is 10.0.2.15/24, default route via 10.0.2.2%s\n", ifnet_name(vnet_ifp), ifnet_unit(vnet_ifp),
	    err ? " (route failed)" : "");
}

static void
vnet_thread(__unused void *arg, __unused wait_result_t wr)
{
	uint32_t want_ip = 1;
	uint64_t ticks = 0;

	(void)PE_parse_boot_argn("vnet_ip", &want_ip, sizeof(want_ip));
	for (;;) {
		vnet_rx_poll();
		if (vr(VM_INT_STATUS)) {
			vw(VM_INT_ACK, vr(VM_INT_STATUS));
		}
		lck_mtx_lock(&vnet_tx_lock);
		vnet_tx_reclaim();
		lck_mtx_unlock(&vnet_tx_lock);
		/* the address once the system is far enough along to have sockets (a second in) */
		if (want_ip && ++ticks == 1000000 / vnet_poll_us) {
			vnet_configure();
		}
		delay_for_interval(vnet_poll_us, NSEC_PER_USEC);
	}
}

void tvpi_vnet_init(void);

void
tvpi_vnet_init(void)
{
	uint32_t enabled = 1;
	uint64_t phys = 0xFD580000ULL;

	(void)PE_parse_boot_argn("vnet", &enabled, sizeof(enabled));
	(void)PE_parse_boot_argn("vnet_base", &phys, sizeof(phys));
	(void)PE_parse_boot_argn("vnet_poll_us", &vnet_poll_us, sizeof(vnet_poll_us));
	(void)PE_parse_boot_argn("vnet_trace", &vnet_trace, sizeof(vnet_trace));
	if (!enabled || vnet_poll_us < 100) {
		vnet_poll_us = vnet_poll_us < 100 ? 1000 : vnet_poll_us;
		if (!enabled) {
			return;
		}
	}
	vbase = ml_io_map((vm_offset_t)phys, 0x200);
	if (!vbase || vr(VM_MAGIC) != 0x74726976 || vr(VM_VERSION) != 2 || vr(VM_DEVICE_ID) != 1) {
		/* no device (a real Pi, or QEMU without -device virtio-net-device): nothing to say */
		if (vbase && vr(VM_MAGIC) == 0x74726976 && vr(VM_DEVICE_ID) == 0) {
			printf("tvpi_vnet: virtio slot at 0x%llx is empty\n", phys);
		}
		return;
	}

	vw(VM_STATUS, 0);
	vw(VM_STATUS, ST_ACK);
	vw(VM_STATUS, ST_ACK | ST_DRIVER);
	vw(VM_DEV_FEAT_SEL, 0);
	uint32_t f0 = vr(VM_DEV_FEAT);
	vw(VM_DEV_FEAT_SEL, 1);
	uint32_t f1 = vr(VM_DEV_FEAT);
	if (!(f1 & F_VERSION_1)) {
		printf("tvpi_vnet: device is not virtio 1.0\n");
		return;
	}
	vw(VM_DRV_FEAT_SEL, 0);
	vw(VM_DRV_FEAT, f0 & F_NET_MAC);
	vw(VM_DRV_FEAT_SEL, 1);
	vw(VM_DRV_FEAT, F_VERSION_1);
	vw(VM_STATUS, ST_ACK | ST_DRIVER | ST_FEATURES_OK);
	if (!(vr(VM_STATUS) & ST_FEATURES_OK)) {
		printf("tvpi_vnet: features refused\n");
		return;
	}
	for (int i = 0; i < ETHER_ADDR_LEN; i++) {
		vnet_mac[i] = (f0 & F_NET_MAC) ? *(volatile uint8_t *)(vbase + VM_CONFIG + i) : (uint8_t)(i == 0 ? 0x02 : i);
	}
	vq_setup(RXQ, true);
	vq_setup(TXQ, false);
	vw(VM_STATUS, ST_ACK | ST_DRIVER | ST_FEATURES_OK | ST_DRIVER_OK);
	vw(VM_QUEUE_NOTIFY, RXQ);

	struct ifnet_init_eparams init;
	bzero(&init, sizeof(init));
	init.ver = IFNET_INIT_CURRENT_VERSION;
	init.len = sizeof(init);
	init.flags = IFNET_INIT_LEGACY | IFNET_INIT_NX_NOAUTO;
	init.output = vnet_output;
	init.uniqueid = "tvpi_vnet0";
	init.uniqueid_len = sizeof("tvpi_vnet0") - 1;
	init.name = "en";
	init.unit = 0;
	init.family = IFNET_FAMILY_ETHERNET;
	init.type = IFT_ETHER;
	init.demux = ether_demux;
	init.add_proto = ether_add_proto;
	init.del_proto = ether_del_proto;
	init.check_multi = ether_check_multi;
	init.framer_extended = ether_frameout_extended;
	init.ioctl = vnet_ioctl;
	init.detach = vnet_detach;
	init.broadcast_addr = etherbroadcastaddr;
	init.broadcast_len = ETHER_ADDR_LEN;
	if (ifnet_allocate_extended(&init, &vnet_ifp) != 0) {
		printf("tvpi_vnet: ifnet_allocate failed\n");
		return;
	}
	ifnet_set_offload(vnet_ifp, 0);
	ifnet_set_mtu(vnet_ifp, ETHERMTU);
	ifnet_set_hdrlen(vnet_ifp, ETHER_HDR_LEN);
	ifnet_set_flags(vnet_ifp, IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST, 0xffff);
	ifnet_set_baudrate(vnet_ifp, 1000000000ULL);
	/* the address goes in at attach: set afterwards (ifnet_set_lladdr), frames went out from 00:00:00:00:00:00 */
	struct sockaddr_dl sdl;
	bzero(&sdl, sizeof(sdl));
	sdl.sdl_len = sizeof(sdl);
	sdl.sdl_family = AF_LINK;
	sdl.sdl_type = IFT_ETHER;
	sdl.sdl_alen = ETHER_ADDR_LEN;
	memcpy(LLADDR(&sdl), vnet_mac, ETHER_ADDR_LEN);
	if (ifnet_attach(vnet_ifp, &sdl) != 0) {
		printf("tvpi_vnet: ifnet_attach failed\n");
		ifnet_release(vnet_ifp);
		vnet_ifp = NULL;
		return;
	}
	bpfattach(vnet_ifp, DLT_EN10MB, sizeof(struct ether_header));

	thread_t thread;
	if (kernel_thread_start(vnet_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
	printf("tvpi_vnet: en0 on virtio-net at 0x%llx, %02x:%02x:%02x:%02x:%02x:%02x, polled every %u us\n", phys,
	    vnet_mac[0], vnet_mac[1], vnet_mac[2], vnet_mac[3], vnet_mac[4], vnet_mac[5], vnet_poll_us);
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
