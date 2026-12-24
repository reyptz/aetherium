# shinra-agent

Agent eBPF de Shinra. Il observe les leurres depuis le noyau Linux et transmet
ce qu'il voit à `aetherium-api`, qui l'affiche dans la console (vue *Shinra*).

## Ce qu'il surveille

| Appel système | Où | Type d'événement |
|---|---|---|
| `open`, `openat`, `openat2` | sur un chemin piège, partout sur la machine | `detection` |
| `execve`, `execveat` | dans un conteneur leurre | `alert` |
| `connect` (IPv4, IPv6) | dans un conteneur leurre | `alert` |

Le tri se fait dans le noyau : l'activité ordinaire de la machine ne remonte
pas. Les leurres viennent de l'API, relue toutes les 15 secondes ; un conteneur
déployé depuis la console est donc surveillé sans redémarrer l'agent. Un leurre
lancé à la main l'est aussi, si son `container_id` est renseigné.

Une même action répétée n'est transmise qu'une fois toutes les 5 secondes. Si
l'API ne répond pas, jusqu'à 10 000 événements attendent ; au-delà, les pertes
sont comptées dans le journal.

## Neutralisation (désactivée par défaut)

`SHINRA_AGENT_KILL=true` tue un processus à sa troisième action suspecte
(`SHINRA_AGENT_KILL_THRESHOLD`), et l'enregistre comme `neutralization`.

- **Dans un conteneur leurre seulement.** Un programme de l'hôte qui lit un
  chemin piège, une sauvegarde par exemple, est signalé et jamais tué.
- Comptent les lancements de programme et l'accès aux chemins pièges, par
  processus ; le compte repart de zéro après dix minutes sans action. Les connexions sont signalées
  sans compter : le service leurre peut lui-même en ouvrir.
- Un interpréteur lance chaque commande dans un nouveau processus, qui a son
  propre compte. Avec un seuil de 1, toute commande lancée dans le leurre est
  tuée, y compris par `docker exec`.
- Le noyau envoie le signal pendant l'appel fautif : aucun autre processus ne
  peut être atteint par erreur.

## Installation

Il faut un noyau 5.8 ou plus récent, et cgroup v2 pour l'intérieur des
conteneurs. RHEL 9, Debian 12 et Ubuntu 22.04 conviennent.

```bash
# Debian, Ubuntu ; sur RHEL : dnf install clang libbpf-devel
sudo apt-get install -y clang libbpf-dev
cargo build --release --locked

sudo install -m 0755 target/release/shinra-agent /usr/local/bin/
sudo install -d -m 0700 /etc/shinra-agent
sudo install -m 0600 packaging/agent.env.example /etc/shinra-agent/agent.env
# Collez la valeur de AETHERIUM_SHINRA_AGENT_TOKEN de l'API, puis Ctrl-D.
sudo install -m 0600 /dev/stdin /etc/shinra-agent/token
sudo install -m 0644 packaging/shinra-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now shinra-agent
journalctl -u shinra-agent -f
```

L'unité ne garde que `CAP_BPF` et `CAP_PERFMON`. Elle demande systemd 247 ou
plus récent (`LoadCredential`).

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `SHINRA_AGENT_API_URL` | `http://127.0.0.1:8080` | adresse de l'API |
| `SHINRA_AGENT_ALLOW_HTTP` | `false` | accepter `http` vers une autre machine : le jeton y circule en clair |
| `AETHERIUM_SHINRA_AGENT_TOKEN` | — | jeton de l'agent |
| `SHINRA_AGENT_TOKEN_FILE` | — | fichier contenant ce jeton, prioritaire |
| `SHINRA_AGENT_WATCH` | — | chemins pièges : `/chemin` ou `/chemin=<n° du leurre>`, séparés par des virgules |
| `SHINRA_AGENT_KILL` | `false` | tuer les processus suspects dans les leurres |
| `SHINRA_AGENT_KILL_THRESHOLD` | `3` | nombre d'actions avant de tuer |
| `RUST_LOG` | `info` | niveau du journal |

Une valeur illisible empêche l'agent de démarrer.

## Limites

- Le chemin comparé est celui que donne le programme. Un chemin relatif, un lien
  symbolique ou `/srv//leurre` échappent à la détection.
- Un appel est signalé quand il commence : une ouverture refusée l'est aussi.
- Les numéros de processus sont ceux du noyau. Sous WSL ou Docker Desktop, ils
  diffèrent de ceux qu'affiche `ps`.
- L'agent ne lit pas la mémoire des processus et n'en extrait aucune clé.
- Un attaquant devenu administrateur de l'hôte peut arrêter l'agent.

## Développement

```bash
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

La compilation demande Linux. `ebpf/main.bpf.c` est compilé par `build.rs` et
embarqué dans le binaire. Sa licence est GPL-2.0 ou BSD-3-Clause, celle du reste
de l'agent Apache-2.0.

Pour l'essayer dans un conteneur : `--privileged --pid=host --cgroupns=host`,
avec `tracefs` monté sur `/sys/kernel/tracing`.
