// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/* Copyright (c) 2026 Shinra Defense */

/*
 * Observation seule, sauf si l'agent fixe KILL_THRESHOLD : le processus qui
 * agit dans un leurre est alors tué d'ici, au moment de son appel. Le désigner
 * plus tard par son numéro risquerait d'en atteindre un autre.
 *
 * Le tri se fait ici, dans le noyau. Seuls remontent les accès à un chemin
 * surveillé et l'activité des conteneurs leurres ; le reste du système ne
 * coûte qu'une recherche dans une table.
 */

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define PATH_LEN 256
#define COMM_LEN 16
#define SOCKADDR_IN_LEN 16
#define SOCKADDR_IN6_LEN 28

#define SIGKILL 9
/* Un processus calme aussi longtemps repart de zéro. */
#define STRIKE_MEMORY_NS (600ULL * 1000 * 1000 * 1000)

/* Actions tolérées avant de tuer ; 0, la valeur par défaut : jamais. */
const volatile __u32 KILL_THRESHOLD = 0;

enum kind {
    KIND_OPEN = 0,
    KIND_EXEC = 1,
    KIND_CONNECT = 2,
};

/* Même disposition que `RawEvent` dans src/event.rs. */
struct event {
    __u64 time_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 uid;
    __u16 kind;
    __u16 killed;
    __u32 data_len;
    char comm[COMM_LEN];
    __u8 data[PATH_LEN]; /* chemin, ou adresse de destination */
};

struct path_key {
    __u32 prefix_bits;
    char path[PATH_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} EVENTS SEC(".maps");

/*
 * Chemins surveillés, cherchés par préfixe. Chacun y figure deux fois, suivi
 * d'un zéro et suivi de « / » : `/srv/leurre` n'attrape pas `/srv/leurres`.
 */
struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 512);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct path_key);
    __type(value, __u32);
} WATCHED_PATHS SEC(".maps");

/* Groupes de contrôle des conteneurs leurres. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u32);
} DECOY_CGROUPS SEC(".maps");

/* Événements perdus, tampon plein. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} DROPPED SEC(".maps");

/* La clé ne tient pas dans la pile de 512 octets avec le reste. */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct path_key);
} SCRATCH SEC(".maps");

struct strikes {
    __u64 last_ns;
    __u64 count;
};

/* Actions suspectes par processus, dans les leurres seulement. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct strikes);
} STRIKES SEC(".maps");

/* Format de tracepoint/syscalls/sys_enter_*, stable entre noyaux 64 bits. */
struct sys_enter {
    __u64 common;
    __s64 id;
    __u64 args[6];
};

static __always_inline struct event *reserve(__u16 kind)
{
    struct event *e = bpf_ringbuf_reserve(&EVENTS, sizeof(*e), 0);
    if (!e) {
        __u32 zero = 0;
        __u64 *dropped = bpf_map_lookup_elem(&DROPPED, &zero);
        if (dropped)
            *dropped += 1;
        return 0;
    }
    e->time_ns = bpf_ktime_get_ns();
    e->cgroup_id = bpf_get_current_cgroup_id();
    e->pid = bpf_get_current_pid_tgid() >> 32;
    /* L'identifiant de groupe occupe les 32 bits de poids fort. */
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->kind = kind;
    e->killed = 0;
    e->data_len = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    return e;
}

static __always_inline int in_decoy(void)
{
    __u64 cgroup = bpf_get_current_cgroup_id();
    return bpf_map_lookup_elem(&DECOY_CGROUPS, &cgroup) != 0;
}

/*
 * Compte une action suspecte et tue le processus au seuil. À n'appeler que
 * dans un leurre : un programme de l'hôte, une sauvegarde par exemple, peut
 * lire un chemin surveillé sans être hostile.
 */
static __always_inline __u16 strike(void)
{
    if (!KILL_THRESHOLD)
        return 0;
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 now = bpf_ktime_get_ns();
    struct strikes next = { .last_ns = now, .count = 1 };
    struct strikes *known = bpf_map_lookup_elem(&STRIKES, &pid);
    if (known && now - known->last_ns < STRIKE_MEMORY_NS)
        next.count = known->count + 1;
    if (next.count < KILL_THRESHOLD) {
        bpf_map_update_elem(&STRIKES, &pid, &next, BPF_ANY);
        return 0;
    }
    bpf_map_delete_elem(&STRIKES, &pid);
    return bpf_send_signal(SIGKILL) == 0;
}

static __always_inline int on_open(const void *user_path)
{
    __u32 zero = 0;
    struct path_key *key = bpf_map_lookup_elem(&SCRATCH, &zero);
    if (!key)
        return 0;
    long len = bpf_probe_read_user_str(key->path, sizeof(key->path), user_path);
    if (len <= 1)
        return 0;
    key->prefix_bits = (__u32)len * 8;
    if (!bpf_map_lookup_elem(&WATCHED_PATHS, key))
        return 0;
    /* Compté même si l'événement se perd. */
    __u16 killed = in_decoy() ? strike() : 0;
    struct event *e = reserve(KIND_OPEN);
    if (!e)
        return 0;
    e->killed = killed;
    /* Le chemin comparé, pas une relecture : le programme observé pourrait
     * l'avoir changé entre-temps. */
    bpf_probe_read_kernel(e->data, sizeof(e->data), key->path);
    e->data_len = (__u32)(len - 1);
    bpf_ringbuf_submit(e, 0);
    return 0;
}

static __always_inline int on_exec(const void *user_path)
{
    if (!in_decoy())
        return 0;
    __u16 killed = strike();
    struct event *e = reserve(KIND_EXEC);
    if (!e)
        return 0;
    e->killed = killed;
    /* Chemin illisible : l'exécution est signalée quand même. */
    long len = bpf_probe_read_user_str(e->data, sizeof(e->data), user_path);
    e->data_len = len > 0 ? len - 1 : 0; /* sans le zéro final */
    bpf_ringbuf_submit(e, 0);
    return 0;
}

/* Absent sur arm64, où la bibliothèque C n'utilise qu'openat. */
SEC("tracepoint/syscalls/sys_enter_open")
int shinra_open(struct sys_enter *ctx)
{
    return on_open((const void *)ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int shinra_openat(struct sys_enter *ctx)
{
    return on_open((const void *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int shinra_openat2(struct sys_enter *ctx)
{
    return on_open((const void *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int shinra_execve(struct sys_enter *ctx)
{
    return on_exec((const void *)ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_enter_execveat")
int shinra_execveat(struct sys_enter *ctx)
{
    return on_exec((const void *)ctx->args[1]);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int shinra_connect(struct sys_enter *ctx)
{
    if (!in_decoy())
        return 0;
    /* Signalé, jamais puni : le service leurre peut lui-même se connecter. */
    const void *user_addr = (const void *)ctx->args[1];
    struct event *e = reserve(KIND_CONNECT);
    if (!e)
        return 0;
    /* Tailles fixes, exigées par le vérificateur : une adresse IPv4 en fin de
     * page mémoire ne se lit que sur sa propre longueur. */
    if (!bpf_probe_read_user(e->data, SOCKADDR_IN6_LEN, user_addr)) {
        e->data_len = SOCKADDR_IN6_LEN;
    } else if (!bpf_probe_read_user(e->data, SOCKADDR_IN_LEN, user_addr)) {
        e->data_len = SOCKADDR_IN_LEN;
    } else {
        bpf_ringbuf_discard(e, 0);
        return 0;
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
