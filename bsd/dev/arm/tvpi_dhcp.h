/*
 * tvpi_dhcp.h -- a small DHCP client (RFC 2131) inside the kernel, for an Ethernet driver that has no one
 * else to configure it.
 *
 * configd's IPConfiguration only manages interfaces that IOKit's IONetworkInterface names, and this kernel
 * attaches its drivers with the BSD interface KPI, so nobody in user space asks for a lease. The console
 * root has no DHCP client either. So the driver's own thread runs one: it builds DISCOVER and REQUEST
 * frames itself and sends them with the driver's raw transmit, and it takes the server's replies (UDP to
 * port 68) off the receive path before they reach the stack. With a lease, the address, netmask and
 * broadcast address go on with SIOCAIFADDR and the default route with an RTM_ADD on a routing socket, as
 * ifconfig(8) and route(8) would. The lease is renewed at T1 and dropped when it runs out, and asked
 * for again (INIT-REBOOT style: DISCOVER with the old address requested) when the link comes back.
 *
 * Everything here runs on the driver's polling thread, one call at a time: no locks.
 *
 * The lease is published for user space as sysctl net.tvpi_lease: "<ifname> <address> <mask> <router> <dns>"
 * (libtvpi gives the router and DNS server to configd), and logged on the console.
 *
 * Driver interface:
 *   dhcp_attach(ifp, mac, xmit)  at attach time
 *   dhcp_link(up)                when the PHY reports a change
 *   dhcp_input(frame, len)       for every frame received; true when it was a reply for us (consumed)
 *   dhcp_tick()                  often (every few milliseconds) from the same thread
 */

#include <sys/sysctl.h>
#include <net/route.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <netinet/udp.h>

#define DHCP_SERVER_PORT        67
#define DHCP_CLIENT_PORT        68
#define DHCP_MAGIC              0x63825363
#define DHCP_FRAME_MAX          600

/* message types (option 53) */
#define DHCPDISCOVER            1
#define DHCPOFFER               2
#define DHCPREQUEST             3
#define DHCPDECLINE             4
#define DHCPACK                 5
#define DHCPNAK                 6

enum dhcp_state { D_OFF, D_SELECTING, D_REQUESTING, D_BOUND, D_RENEWING };

static struct {
	ifnet_t ifp;
	uint8_t mac[ETHER_ADDR_LEN];
	void (*xmit)(const uint8_t *frame, size_t len);
	enum dhcp_state st;
	uint32_t xid;
	unsigned tries;
	uint64_t next_tx;               /* mach_absolute_time of the next (re)transmission */
	uint64_t t1_at, expire_at;      /* renewal and expiry of the lease */
	uint32_t offer_ip, server;      /* the offer being requested, and its server */
	/* the lease (host order) */
	uint32_t ip, mask, router, dns, lease_s;
	/* what is configured on the interface */
	uint32_t cfg_ip, cfg_router;
	bool apply;                     /* an ACK came: configure from the thread's next tick */
	bool link;
	unsigned leases;                /* ACKs taken, for the log and the self-test */
} dh;

static char tvpi_lease[96];
SYSCTL_STRING(_net, OID_AUTO, tvpi_lease, CTLFLAG_RD | CTLFLAG_LOCKED, tvpi_lease, sizeof(tvpi_lease),
    "the in-kernel DHCP client's lease: interface address mask router dns");

static uint64_t
dh_ms(uint64_t ms)
{
	uint64_t abs;
	nanoseconds_to_absolutetime(ms * NSEC_PER_MSEC, &abs);
	return abs;
}

static const char *
dh_ip(uint32_t a, char buf[16])
{
	snprintf(buf, 16, "%u.%u.%u.%u", a >> 24, (a >> 16) & 0xff, (a >> 8) & 0xff, a & 0xff);
	return buf;
}

static uint16_t
dh_cksum(const uint8_t *p, size_t len, uint32_t sum)
{
	for (size_t i = 0; i + 1 < len; i += 2) {
		sum += (uint32_t)(p[i] << 8 | p[i + 1]);
	}
	if (len & 1) {
		sum += (uint32_t)(p[len - 1] << 8);
	}
	while (sum >> 16) {
		sum = (sum & 0xffff) + (sum >> 16);
	}
	return (uint16_t)~sum;
}

static inline void
put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)v;
}

static inline void
put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}

static inline uint32_t
get32(const uint8_t *p)
{
	return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* A DISCOVER or REQUEST, broadcast at both layers (we may have no address yet; RFC 2131 4.4.4). */
static void
dh_send(int type)
{
	uint8_t f[DHCP_FRAME_MAX];
	uint8_t *ip = f + 14, *udp = ip + 20, *b = udp + 8, *o = b + 240;
	bool renewing = dh.st == D_RENEWING;

	bzero(f, sizeof(f));
	memset(f, 0xff, 6);
	memcpy(f + 6, dh.mac, 6);
	put16(f + 12, ETHERTYPE_IP);

	b[0] = 1;                               /* BOOTREQUEST */
	b[1] = 1;                               /* Ethernet */
	b[2] = 6;
	put32(b + 4, dh.xid);
	put16(b + 8, (uint16_t)MIN(dh.tries, 0xffff)); /* secs: near enough */
	put16(b + 10, 0x8000);                  /* broadcast replies */
	if (renewing) {
		put32(b + 12, dh.ip);           /* ciaddr */
	}
	memcpy(b + 28, dh.mac, 6);              /* chaddr */
	put32(b + 236, DHCP_MAGIC);

	*o++ = 53; *o++ = 1; *o++ = (uint8_t)type;
	*o++ = 61; *o++ = 7; *o++ = 1; memcpy(o, dh.mac, 6); o += 6;  /* client identifier */
	*o++ = 57; *o++ = 2; put16(o, 1500); o += 2;                  /* maximum message size */
	*o++ = 12; *o++ = 4; memcpy(o, "tvpi", 4); o += 4;            /* host name */
	if (type == DHCPREQUEST && !renewing) {
		*o++ = 50; *o++ = 4; put32(o, dh.offer_ip); o += 4;   /* requested address */
		*o++ = 54; *o++ = 4; put32(o, dh.server); o += 4;     /* the server chosen */
	} else if (type == DHCPDISCOVER && dh.ip) {
		*o++ = 50; *o++ = 4; put32(o, dh.ip); o += 4;         /* the address we had */
	}
	*o++ = 55; *o++ = 6;                    /* parameters: mask, router, DNS, lease, T1, T2 */
	*o++ = 1; *o++ = 3; *o++ = 6; *o++ = 51; *o++ = 58; *o++ = 59;
	*o++ = 255;
	size_t blen = MAX((size_t)(o - b), 300);        /* BOOTP's minimum */

	ip[0] = 0x45;
	put16(ip + 2, (uint16_t)(20 + 8 + blen));
	ip[8] = 64;
	ip[9] = IPPROTO_UDP;
	put32(ip + 12, renewing ? dh.ip : 0);
	put32(ip + 16, 0xffffffff);
	put16(ip + 10, dh_cksum(ip, 20, 0));
	put16(udp, DHCP_CLIENT_PORT);
	put16(udp + 2, DHCP_SERVER_PORT);
	put16(udp + 4, (uint16_t)(8 + blen));   /* UDP checksum 0: none */

	dh.xmit(f, 14 + 20 + 8 + blen);
}

static void
dh_start(void)
{
	dh.st = D_SELECTING;
	dh.xid = (uint32_t)(mach_absolute_time() ^ (dh.mac[4] << 8 | dh.mac[5]) ^ 0x5a17c3e1);
	dh.tries = 0;
	dh.next_tx = mach_absolute_time();
}

static void
dhcp_attach(ifnet_t ifp, const uint8_t mac[ETHER_ADDR_LEN], void (*xmit)(const uint8_t *, size_t))
{
	dh.ifp = ifp;
	memcpy(dh.mac, mac, ETHER_ADDR_LEN);
	dh.xmit = xmit;
	dh.st = D_OFF;
}

static void
dhcp_link(bool up)
{
	dh.link = up;
	if (up) {
		dh_start();
	} else {
		dh.st = D_OFF;
	}
}

/* A reply for us? Then note what it says; the configuration itself happens in dhcp_tick. */
static bool
dhcp_input(const uint8_t *f, size_t len)
{
	if (len < 14 + 20 + 8 + 240 || f[12] != 0x08 || f[13] != 0x00) {
		return false;
	}
	const uint8_t *ip = f + 14;
	size_t ihl = (ip[0] & 0x0f) * 4u;
	if ((ip[0] >> 4) != 4 || ip[9] != IPPROTO_UDP || ihl < 20 || len < 14 + ihl + 8 + 240 ||
	    (ip[6] & 0x3f) != 0 || ip[7] != 0) {        /* not a fragment */
		return false;
	}
	const uint8_t *udp = ip + ihl, *b = udp + 8;
	if ((udp[2] << 8 | udp[3]) != DHCP_CLIENT_PORT) {
		return false;
	}
	/* a DHCP reply to us, whatever happens next: nobody else on this system listens on port 68 */
	size_t blen = MIN(len - 14 - ihl - 8, (size_t)((udp[4] << 8 | udp[5]) - 8));
	if (b[0] != 2 || get32(b + 4) != dh.xid || memcmp(b + 28, dh.mac, 6) != 0 || get32(b + 236) != DHCP_MAGIC ||
	    blen < 241) {
		return true;
	}
	int type = 0;
	uint32_t mask = 0, router = 0, dns = 0, lease = 0, server = 0;
	for (size_t i = 240; i < blen && b[i] != 255;) {
		uint8_t opt = b[i], olen;
		if (opt == 0) {
			i++;
			continue;
		}
		if (i + 2 > blen || i + 2 + (olen = b[i + 1]) > blen) {
			break;
		}
		const uint8_t *v = b + i + 2;
		switch (opt) {
		case 53: if (olen >= 1) { type = v[0]; } break;
		case 1: if (olen >= 4) { mask = get32(v); } break;
		case 3: if (olen >= 4) { router = get32(v); } break;
		case 6: if (olen >= 4) { dns = get32(v); } break;
		case 51: if (olen >= 4) { lease = get32(v); } break;
		case 54: if (olen >= 4) { server = get32(v); } break;
		}
		i += 2u + olen;
	}
	uint32_t yiaddr = get32(b + 16);
	char a[16], s[16];

	if (type == DHCPOFFER && dh.st == D_SELECTING && yiaddr) {
		dh.offer_ip = yiaddr;
		dh.server = server ? server : get32(ip + 12);
		printf("genet: DHCP offer of %s from %s\n", dh_ip(yiaddr, a), dh_ip(dh.server, s));
		dh.st = D_REQUESTING;
		dh.tries = 0;
		dh.next_tx = mach_absolute_time();
	} else if (type == DHCPACK && (dh.st == D_REQUESTING || dh.st == D_RENEWING) && yiaddr) {
		dh.ip = yiaddr;
		dh.mask = mask ? mask : 0xffffff00;
		dh.router = router;
		dh.dns = dns;
		dh.lease_s = lease ? lease : 3600;
		if (server) {
			dh.server = server;
		}
		uint64_t now = mach_absolute_time();
		uint64_t lease_ms = dh.lease_s == 0xffffffff ? 0 : (uint64_t)dh.lease_s * 1000;
		dh.t1_at = lease_ms ? now + dh_ms(lease_ms / 2) : ~0ULL;
		dh.expire_at = lease_ms ? now + dh_ms(lease_ms) : ~0ULL;
		dh.st = D_BOUND;
		dh.apply = true;
	} else if (type == DHCPNAK && (dh.st == D_REQUESTING || dh.st == D_RENEWING)) {
		printf("genet: DHCP NAK from %s\n", dh_ip(get32(ip + 12), a));
		dh.ip = 0;
		dh_start();
	}
	return true;
}

static void
dh_sin(struct sockaddr_in *sin, uint32_t addr)
{
	bzero(sin, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	sin->sin_addr.s_addr = htonl(addr);
}

/* The default route (dst 0/0), added or deleted as route(8) would. */
static int
dh_route(int type, uint32_t gw)
{
	socket_t so = NULL;
	struct {
		struct rt_msghdr hdr;
		struct sockaddr_in dst, gw, mask;
	} msg;
	bzero(&msg, sizeof(msg));
	msg.hdr.rtm_msglen = sizeof(msg);
	msg.hdr.rtm_version = RTM_VERSION;
	msg.hdr.rtm_type = (u_char)type;
	msg.hdr.rtm_flags = RTF_UP | RTF_GATEWAY | RTF_STATIC;
	msg.hdr.rtm_addrs = RTA_DST | RTA_GATEWAY | RTA_NETMASK;
	msg.hdr.rtm_seq = 1;
	dh_sin(&msg.dst, 0);
	dh_sin(&msg.gw, gw);
	dh_sin(&msg.mask, 0);
	if (sock_socket(PF_ROUTE, SOCK_RAW, 0, NULL, NULL, &so) != 0) {
		return ENOBUFS;
	}
	struct iovec iov = { .iov_base = &msg, .iov_len = sizeof(msg) };
	struct msghdr mh;
	size_t sent = 0;
	bzero(&mh, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	int err = sock_send(so, &mh, 0, &sent);
	sock_close(so);
	return err;
}

static int
dh_ifaddr(unsigned long cmd, uint32_t addr, uint32_t mask)
{
	socket_t so = NULL;
	struct ifaliasreq ifra;
	int err;

	if (sock_socket(PF_INET, SOCK_DGRAM, 0, NULL, NULL, &so) != 0) {
		return ENOBUFS;
	}
	bzero(&ifra, sizeof(ifra));
	snprintf(ifra.ifra_name, sizeof(ifra.ifra_name), "%s%u", ifnet_name(dh.ifp), ifnet_unit(dh.ifp));
	dh_sin((struct sockaddr_in *)&ifra.ifra_addr, addr);
	if (cmd == SIOCAIFADDR) {
		dh_sin((struct sockaddr_in *)&ifra.ifra_mask, mask);
		dh_sin((struct sockaddr_in *)&ifra.ifra_broadaddr, (addr & mask) | ~mask);
		err = sock_ioctl(so, SIOCAIFADDR, &ifra);
	} else {
		struct ifreq ifr;
		bzero(&ifr, sizeof(ifr));
		strlcpy(ifr.ifr_name, ifra.ifra_name, sizeof(ifr.ifr_name));
		memcpy(&ifr.ifr_addr, &ifra.ifra_addr, sizeof(struct sockaddr_in));
		err = sock_ioctl(so, SIOCDIFADDR, &ifr);
	}
	sock_close(so);
	return err;
}

static void
dh_unconfigure(void)
{
	if (dh.cfg_router) {
		(void)dh_route(RTM_DELETE, dh.cfg_router);
		dh.cfg_router = 0;
	}
	if (dh.cfg_ip) {
		(void)dh_ifaddr(SIOCDIFADDR, dh.cfg_ip, 0);
		dh.cfg_ip = 0;
	}
	tvpi_lease[0] = 0;
}

static void
dh_configure(void)
{
	char a[16], m[16], r[16], d[16], s[16];
	int err = 0, rerr = 0;

	dh.apply = false;
	if (dh.cfg_ip != dh.ip || dh.cfg_router != dh.router) {
		dh_unconfigure();
		err = dh_ifaddr(SIOCAIFADDR, dh.ip, dh.mask);
		if (err == 0) {
			dh.cfg_ip = dh.ip;
			if (dh.router) {
				rerr = dh_route(RTM_ADD, dh.router);
				if (rerr == EEXIST) {   /* someone else's default route: ours instead */
					(void)dh_route(RTM_DELETE, dh.router);
					rerr = dh_route(RTM_ADD, dh.router);
				}
				if (rerr == 0) {
					dh.cfg_router = dh.router;
				}
			}
		}
	}
	dh.leases++;
	snprintf(tvpi_lease, sizeof(tvpi_lease), "%s%u %s %s %s %s", ifnet_name(dh.ifp), ifnet_unit(dh.ifp),
	    dh_ip(dh.ip, a), dh_ip(dh.mask, m), dh_ip(dh.router, r), dh_ip(dh.dns, d));
	printf("genet: DHCP lease: %s%u %s netmask %s router %s DNS %s from %s for %u s%s%s\n", ifnet_name(dh.ifp),
	    ifnet_unit(dh.ifp), a, m, r, d, dh_ip(dh.server, s), dh.lease_s, err ? " (SIOCAIFADDR failed)" : "",
	    rerr ? " (default route failed)" : "");
}

static void
dhcp_tick(void)
{
	uint64_t now = mach_absolute_time();

	if (dh.apply) {
		dh_configure();
	}
	switch (dh.st) {
	case D_OFF:
		return;
	case D_BOUND:
		if (now >= dh.t1_at) {
			dh.st = D_RENEWING;
			dh.xid++;
			dh.tries = 0;
			dh.next_tx = now;
		}
		return;
	case D_RENEWING:
		if (now >= dh.expire_at) {
			printf("genet: DHCP lease expired\n");
			dh_unconfigure();
			dh.ip = 0;
			dh_start();
			return;
		}
		if (now >= dh.next_tx) {
			dh_send(DHCPREQUEST);
			dh.tries++;
			dh.next_tx = now + dh_ms(10000);
		}
		return;
	case D_SELECTING:
		if (now >= dh.next_tx) {
			if (dh.tries == 0) {
				printf("genet: DHCP discover\n");
			}
			dh_send(DHCPDISCOVER);
			/* 1, 2, 4, 8, then every 16 s */
			dh.next_tx = now + dh_ms(1000u << MIN(dh.tries, 4u));
			dh.tries++;
		}
		return;
	case D_REQUESTING:
		if (now >= dh.next_tx) {
			if (dh.tries >= 4) {
				dh_start();     /* no answer to the request: start over */
				return;
			}
			dh_send(DHCPREQUEST);
			dh.next_tx = now + dh_ms(2000u << dh.tries);
			dh.tries++;
		}
		return;
	}
}
