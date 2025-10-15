#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <bpf/bpf_helpers.h>


// Map to hold the port number to be blocked.
// Userspace will write the port to this map.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} port_map SEC(".maps");

// Map to hold the process name (as a char array).
// Userspace will write the target process name here.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, char[16]); 
} proc_name_map SEC(".maps");


/*
 * Helper function to parse packet headers and check for TCP packets.
 */
static __always_inline int is_tcp_packet(struct xdp_md *ctx, struct tcphdr **tcp) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) {
        return 0; // Not a valid Ethernet header
    }

    if (eth->h_proto != __constant_htons(ETH_P_IP)) {
        return 0; // Not an IP packet
    }

    struct iphdr *ip = data + sizeof(*eth);
    if ((void *)(ip + 1) > data_end) {
        return 0; // Not a valid IP header
    }

    if (ip->protocol != IPPROTO_TCP) {
        return 0; // Not a TCP packet
    }

    *tcp = (struct tcphdr *)(ip + 1);
    if ((void *)(*tcp + 1) > data_end) {
        return 0; // Not a valid TCP header
    }

    return 1; // It's a valid TCP packet
}


/*
 * Problem Statement 1: Drop TCP packets on a specific port (default 4040).
 * This program attaches to the XDP (Express Data Path) hook.
 */
SEC("xdp_drop_port")
int drop_tcp_on_port(struct xdp_md *ctx) {
    struct tcphdr *tcp;

    if (!is_tcp_packet(ctx, &tcp)) {
        return XDP_PASS; // Pass non-TCP packets
    }

    __u32 key = 0;
    __u32 *block_port_ptr = bpf_map_lookup_elem(&port_map, &key);

    if (!block_port_ptr) {
        // If map lookup fails, pass the packet.
        return XDP_PASS;
    }

    // Check if the destination port matches the one from the map
    if (tcp->dest == __constant_htons(*block_port_ptr)) {
        bpf_printk("XDP: Dropping TCP packet on port %d\n", *block_port_ptr);
        return XDP_DROP; // Drop the packet
    }

    return XDP_PASS; // Pass all other packets
}


/*
 * Problem Statement 2: Drop packets only for a given process name on all
 * ports except for a specific one (e.g., 4040).
 * This program uses a kprobe on `tcp_sendmsg` to get process context.
 */
SEC("kprobe/tcp_sendmsg")
int drop_for_process(struct pt_regs *ctx) {
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));

    // 1. Check if it's the target process
    __u32 key = 0;
    char *target_proc_name = bpf_map_lookup_elem(&proc_name_map, &key);
    if (!target_proc_name) {
        return 0; // Map not ready, do nothing
    }

    // Compare the current process name with the target process name
    for (int i = 0; i < 16; ++i) {
        if (comm[i] != target_proc_name[i]) {
            return 0; // Not our target process, allow packet
        }
        if (comm[i] == '\0') {
            break; // End of string
        }
    }
    
    return 0; // For the kprobe example, we'll just log
}


/*
 * Problem Statement 2 (Alternative & Better Approach): Using a socket filter.
 * This program attaches to a socket and has access to process context.
 */
SEC("socket_filter")
int drop_for_process_socket(struct __sk_buff *skb) {
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));

    // 1. Check if it's the target process
    __u32 key = 0;
    char *target_proc_name = bpf_map_lookup_elem(&proc_name_map, &key);

    if (!target_proc_name) {
        return SK_PASS;
    }

    // Compare process names
    for (int i = 0; i < 16; ++i) {
        if (comm[i] != target_proc_name[i]) {
            return SK_PASS; // Not the target process
        }
        if (comm[i] == '\0') {
            break;
        }
    }

    // It is the target process. Now, check the port.
    // We need to parse packet headers from sk_buff.
    struct bpf_sock *sk = skb->sk;
    if (!sk) {
        return SK_PASS;
    }

    // The destination port is available in the socket structure.
    __u32 dest_port = sk->dst_port;
    dest_port = __constant_ntohs(dest_port); // Convert from network to host byte order

    __u32 *allowed_port_ptr = bpf_map_lookup_elem(&port_map, &key);
     if (!allowed_port_ptr) {
        return SK_PASS;
    }

    if (dest_port != *allowed_port_ptr) {
        bpf_printk("SOCKET_FILTER: Dropping packet from '%s' to port %d\n", comm, dest_port);
        return SK_DROP; // Drop packet if not going to the allowed port
    }


    bpf_printk("SOCKET_FILTER: Allowing packet from '%s' to port %d\n", comm, dest_port);
    return SK_PASS; // Allow packet to the specific port
}

/*
 * Problem Statement 2 (Preferred): Enforce that a given process name may only
 * connect to a specific TCP port (default: 4040). Drop its other connections.
 *
 * We use the cgroup/connect4 hook which triggers on connect(2) for IPv4.
 * Verdict: return 1 to allow, 0 to reject.
 */
SEC("cgroup/connect4")
int enforce_process_port_connect4(struct bpf_sock_addr *ctx) {
    // Fetch current process name
    char comm[16];
    bpf_get_current_comm(&comm, sizeof(comm));

    // Look up target process name and allowed port from maps
    __u32 key = 0;
    char *target_proc_name = bpf_map_lookup_elem(&proc_name_map, &key);
    if (!target_proc_name) {
        return 1; // No policy configured; allow
    }

    // Compare process names
    for (int i = 0; i < 16; ++i) {
        if (comm[i] != target_proc_name[i]) {
            return 1; // Not the target process; allow
        }
        if (comm[i] == '\0') {
            break;
        }
    }

    // It's the target process. Enforce allowed destination port.
    __u32 *allowed_port_ptr = bpf_map_lookup_elem(&port_map, &key);
    if (!allowed_port_ptr) {
        return 1; // No port configured; allow
    }

    // ctx->user_port is in network byte order
    __u32 dest_port = __constant_ntohs(ctx->user_port);

    if (dest_port != *allowed_port_ptr) {
        bpf_printk("CONNECT4: Dropping connect from '%s' to port %d\n", comm, dest_port);
        return 0; // reject connect
    }

    bpf_printk("CONNECT4: Allowing connect from '%s' to port %d\n", comm, dest_port);
    return 1; // allow
}

char _license[] SEC("license") = "GPL";

