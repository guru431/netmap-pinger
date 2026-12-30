//! A round can span multiple committed revisions. Only uninterrupted bindings
//! are eligible, including when a shared address changes owners during a probe.
use super::{BTreeSet, Graph, HashMap, Monitor, Node, Runtime, Settings, watch};
use indexmap::IndexMap;

struct Original {
    addresses: usize,
    watched: bool,
}

pub(super) struct Members {
    revision: i64,
    current: i64,
    pub settings: Settings,
    pub targets: IndexMap<String, Vec<usize>>,
    pub withdrawn: watch::Sender<BTreeSet<String>>,
    original: Option<HashMap<String, Original>>,
}

impl Members {
    fn new(graph: &Graph) -> Self {
        // Schedule shared addresses only once, in first-appearance order.
        let mut targets = IndexMap::<_, Vec<_>>::new();
        for (i, n) in graph.nodes.iter().enumerate().filter(|(_, n)| n.enabled) {
            for t in &n.addresses {
                targets.entry(t.clone()).or_default().push(i);
            }
        }
        Self {
            revision: graph.revision,
            current: graph.revision,
            settings: graph.settings.clone(),
            targets,
            withdrawn: watch::channel(BTreeSet::new()).0,
            original: None,
        }
    }

    fn edit(&mut self, old: &Graph, new: &Graph) {
        // The common case (no edits) needs only the target index, cached across rounds.
        self.original.get_or_insert_with(|| {
            old.nodes
                .iter()
                .map(|n| {
                    (
                        n.id.clone(),
                        Original {
                            addresses: n.addresses.len(),
                            watched: n.watched(),
                        },
                    )
                })
                .collect()
        });
        let next: HashMap<_, _> = new
            .nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.enabled)
            .flat_map(|(i, n)| {
                n.addresses
                    .iter()
                    .map(move |t| ((n.id.as_str(), t.as_str()), i))
            })
            .collect();
        self.withdrawn.send_if_modified(|removed| {
            let before = self.targets.len();
            self.targets.retain(|t, nodes| {
                nodes.retain_mut(|i| {
                    let Some(&j) = next.get(&(old.nodes[*i].id.as_str(), t.as_str())) else {
                        return false;
                    };
                    *i = j;
                    true
                });
                if nodes.is_empty() {
                    removed.insert(t.clone());
                    return false;
                }
                nodes.sort_unstable();
                true
            });
            before != self.targets.len()
        });
        self.current = new.revision;
    }

    pub fn complete(&self, index: usize, n: &Node) -> bool {
        self.original.as_ref().is_none_or(|original| {
            original
                .get(&n.id)
                .is_some_and(|o| o.addresses == n.addresses.len())
                && n.addresses.iter().all(|target| {
                    self.targets
                        .get(target)
                        .is_some_and(|nodes| nodes.binary_search(&index).is_ok())
                })
        })
    }

    pub fn watched(&self, n: &Node) -> bool {
        n.watched()
            && self
                .original
                .as_ref()
                .is_none_or(|original| original.get(&n.id).is_some_and(|o| o.watched))
    }
}

impl Monitor {
    pub(super) fn index(&mut self, graph: &Graph) -> &Members {
        if self
            .members
            .as_ref()
            .is_none_or(|m| m.revision != graph.revision)
        {
            self.members = Some(Members::new(graph));
        }
        self.members.as_ref().unwrap()
    }
}

impl Runtime {
    pub fn update_graph(&mut self, graph: Graph) {
        if self.monitor.polling
            && let Some(members) = &mut self.monitor.members
            && members.current == self.graph.revision
        {
            members.edit(&self.graph, &graph);
        }
        self.graph = graph;
        // Coalesce edits into one follow-up round with the new settings and targets.
        self.wake.notify_one();
    }

    pub(super) fn accepts(&self, revision: i64) -> bool {
        self.graph.revision == revision
            || (self.monitor.polling
                && self
                    .monitor
                    .members
                    .as_ref()
                    .is_some_and(|m| m.revision == revision && m.current == self.graph.revision))
    }
}
