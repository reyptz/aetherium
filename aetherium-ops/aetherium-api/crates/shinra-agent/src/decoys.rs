//! Retrouve le groupe de contrôle (cgroup v2) des conteneurs leurres.

use std::{collections::HashMap, fs, os::unix::fs::MetadataExt, path::Path};

use crate::api::Honeypot;

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const MAX_DEPTH: usize = 12;
/// Docker et Podman abrègent leurs identifiants à 12 caractères.
const MIN_ID: usize = 12;

/// L'identifiant que le noyau donne à un groupe est l'inode de son dossier.
/// Les sous-groupes d'un conteneur lui appartiennent aussi.
pub fn find_cgroups(root: &Path, honeypots: &[Honeypot]) -> HashMap<u64, i64> {
    let wanted: Vec<(&str, i64)> = honeypots
        .iter()
        .filter_map(|h| Some((h.container_id.as_deref()?, h.id)))
        .filter(|(id, _)| id.len() >= MIN_ID && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .collect();
    let mut found = HashMap::new();
    if !wanted.is_empty() {
        walk(root, &wanted, None, MAX_DEPTH, &mut found);
    }
    found
}

fn walk(
    dir: &Path,
    wanted: &[(&str, i64)],
    owner: Option<i64>,
    depth: usize,
    found: &mut HashMap<u64, i64>,
) {
    // Un groupe peut disparaître pendant la visite.
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(metadata) = entry.metadata() else {
            continue;
        };
        if !metadata.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let owner = owner.or_else(|| {
            wanted
                .iter()
                .find(|(id, _)| container_of(&name).starts_with(id))
                .map(|(_, h)| *h)
        });
        if let Some(honeypot) = owner {
            found.insert(metadata.ino(), honeypot);
        }
        if depth > 0 {
            walk(&entry.path(), wanted, owner, depth - 1, found);
        }
    }
}

/// `docker-<id>.scope`, `libpod-<id>.scope`, `cri-containerd-<id>.scope` ou
/// `<id>` seul, selon le moteur.
fn container_of(name: &str) -> &str {
    let name = name.strip_suffix(".scope").unwrap_or(name);
    name.rsplit('-').next().unwrap_or(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn containers_are_found_with_their_subgroups() {
        let id = "0123456789abcdef".repeat(4);
        let root = std::env::temp_dir().join(format!("shinra-cgroups-{}", std::process::id()));
        let scope = root.join(format!("system.slice/docker-{id}.scope"));
        fs::create_dir_all(scope.join("init.scope")).unwrap();
        fs::create_dir_all(root.join("system.slice/ssh.service")).unwrap();

        let honeypot = |id, container: &str| Honeypot {
            id,
            container_id: Some(container.into()),
        };
        let inode = |path: &Path| fs::metadata(path).unwrap().ino();
        let expected = HashMap::from([(inode(&scope), 5), (inode(&scope.join("init.scope")), 5)]);
        assert_eq!(find_cgroups(&root, &[honeypot(5, &id)]), expected);
        assert_eq!(find_cgroups(&root, &[honeypot(5, &id[..12])]), expected);
        // Un nom ou un fragment désignerait n'importe quel conteneur.
        assert!(find_cgroups(&root, &[honeypot(5, "ssh"), honeypot(6, "0123")]).is_empty());
        fs::remove_dir_all(root).unwrap();
    }
}
