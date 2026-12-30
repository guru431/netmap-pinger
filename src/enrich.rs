//! Offline inventory, SmokePing labels and comments. No probes or DNS lookups.
mod comments;
mod files;
mod inventory;
mod labels;
#[cfg(test)]
mod tests;

use crate::model::{Graph, MAX_BODY};
use anyhow::{Result, ensure};
use serde_json::{Value, json};
use std::{collections::HashMap, path::PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Step {
    Inventory,
    Labels,
    Comments,
}

#[derive(clap::Args)]
struct Files {
    /// Exported graph in Netmap JSON format.
    #[arg(long)]
    map: PathBuf,
    /// Offline network registry (YAML or JSON).
    #[arg(long)]
    network: PathBuf,
    /// Print the report without modifying files.
    #[arg(long)]
    dry_run: bool,
    #[arg(long, required_unless_present = "dry_run")]
    output: Option<PathBuf>,
    #[arg(long, required_unless_present = "dry_run")]
    report: Option<PathBuf>,
}

#[derive(clap::Args, Default)]
struct Channels {
    /// Optional SmokePing group to channel mapping (YAML or JSON).
    #[arg(long)]
    group_map: Option<PathBuf>,
    #[arg(long, default_value = "FPing,FPing6", value_delimiter = ',')]
    probes: Vec<String>,
}

#[derive(clap::Args)]
pub struct Command {
    #[command(flatten)]
    files: Files,
    /// Optional JSON mapping of names to confirmed IP addresses.
    #[arg(long)]
    dns: Option<PathBuf>,
    #[arg(long)]
    smokeping_targets: Option<PathBuf>,
    #[command(flatten)]
    channels: Channels,
    #[arg(long, num_args = 1.., default_values = ["inventory", "labels", "comments"])]
    steps: Vec<Step>,
}

#[derive(clap::Args)]
pub struct Inventory {
    #[command(flatten)]
    files: Files,
    /// JSON mapping of names to confirmed IP addresses.
    #[arg(long)]
    dns: PathBuf,
}

#[derive(clap::Args)]
pub struct Labels {
    #[command(flatten)]
    files: Files,
    #[arg(long)]
    smokeping_targets: PathBuf,
    #[command(flatten)]
    channels: Channels,
}

#[derive(clap::Args)]
pub struct Comments {
    #[command(flatten)]
    files: Files,
}

impl Inventory {
    pub fn run(self) -> Result<()> {
        self.files.process(
            Some(self.dns),
            None,
            Channels::default(),
            &[Step::Inventory],
            false,
        )
    }
}

impl Labels {
    pub fn run(self) -> Result<()> {
        self.files.process(
            None,
            Some(self.smokeping_targets),
            self.channels,
            &[Step::Labels],
            false,
        )
    }
}

impl Comments {
    pub fn run(self) -> Result<()> {
        self.files
            .process(None, None, Channels::default(), &[Step::Comments], false)
    }
}

impl Command {
    pub fn run(self) -> Result<()> {
        self.files.process(
            self.dns,
            self.smokeping_targets,
            self.channels,
            &self.steps,
            true,
        )
    }
}

impl Files {
    fn process(
        self,
        dns: Option<PathBuf>,
        targets: Option<PathBuf>,
        channels: Channels,
        steps: &[Step],
        combined: bool,
    ) -> Result<()> {
        files::distinct_paths(
            [
                Some(&self.map),
                Some(&self.network),
                dns.as_ref(),
                targets.as_ref(),
                channels.group_map.as_ref(),
                self.output.as_ref(),
                self.report.as_ref(),
            ]
            .into_iter()
            .flatten(),
        )?;
        let mut graph = Graph::strict_saved(files::text(&self.map)?.as_bytes())?;
        let network = files::mapping(&self.network, false)?;
        let registry = inventory::Registry::read(&network)?;
        let dns = match dns {
            Some(path) => files::mapping(&path, true)?,
            None => json!({}),
        };
        let groups = files::groups(channels.group_map.as_deref())?;
        let targets = match targets {
            Some(path) => {
                let targets =
                    labels::smokeping_targets(&files::text(&path)?, &groups, &channels.probes);
                ensure!(!targets.is_empty(), "No matching SmokePing targets");
                targets
            }
            None => Default::default(),
        };
        let mut details = json!({});
        // Standalone commands emit their original per-step report, including on dry runs.
        let mut record = |name: &str, data: Value| {
            if combined {
                details[name] = data;
            } else {
                details = data;
            }
        };
        if steps.contains(&Step::Inventory) {
            record("inventory", registry.enrich(&mut graph, &dns)?);
        }
        if steps.contains(&Step::Labels) || steps.contains(&Step::Comments) {
            let sites = labels::sites(&network)?;
            let matches = registry.match_nodes(&graph);
            if steps.contains(&Step::Labels) {
                record(
                    "labels",
                    labels::annotate(&mut graph, &matches, &sites, &targets, &groups),
                );
            }
            if steps.contains(&Step::Comments) {
                record("comments", comments::annotate(&mut graph, &matches, &sites));
            }
        }
        // Check the completed graph with exactly the same rules as the save API.
        let compact = serde_json::to_vec(&graph)?;
        let graph = Graph::strict_saved(&compact)?;
        let formatted = serde_json::to_string_pretty(&graph)? + "\n";
        for (mode, size) in [("formatted", formatted.len()), ("compact", compact.len())] {
            if size > MAX_BODY {
                eprintln!("Warning: {mode} JSON exceeds the 16 MiB request limit");
            }
        }
        if combined {
            details = report(&graph, details);
        }
        let summary = serde_json::to_string_pretty(&details)? + "\n";
        if self.dry_run {
            print!("{summary}");
        } else if let (Some(output), Some(report)) = (self.output, self.report) {
            files::publish_pair((&output, &formatted), (&report, &summary))?;
        }
        Ok(())
    }
}

fn report(graph: &Graph, reports: Value) -> Value {
    let mut rows = vec![];
    let mut index = HashMap::new();
    let mut by_node = HashMap::new();
    for node in &graph.nodes {
        let start = rows.len();
        for target in &node.addresses {
            index.insert((node.id.as_str(), target.as_str()), rows.len());
            rows.push(json!({"node_id":node.id, "name":node.name, "address":target, "site":node.site,
                "channel": node.address_channels.get(target), "comment":node.address_comments.get(target),
                "evidence":{}, "review":[]}));
        }
        by_node.insert(node.id.as_str(), start..rows.len());
    }
    for change in reports["inventory"]["changed_nodes"]
        .as_array()
        .into_iter()
        .flatten()
    {
        for (target, info) in inventory::entries(&change["evidence"]) {
            let key = (change["id"].as_str().unwrap(), target.as_str());
            rows[index[&key]]["evidence"]["inventory"] = info.clone();
        }
    }
    for step in ["inventory", "labels", "comments"] {
        let report = &reports[step];
        if report.is_null() {
            continue;
        }
        for change in report["changes"].as_array().into_iter().flatten() {
            if let Some(key) = change["node_id"].as_str().zip(change["address"].as_str())
                && let Some(&i) = index.get(&key)
            {
                let field = change["field"].as_str().unwrap_or(step);
                rows[i]["evidence"][field] = change.clone();
            }
        }
        for kind in [
            "site_conflicts",
            "ambiguous_interfaces",
            "conflicts",
            "ambiguous_dns",
            "skipped_shared",
        ] {
            for problem in report[kind].as_array().into_iter().flatten() {
                let ids = problem
                    .get("nodes")
                    .or_else(|| problem.get("node_id"))
                    .unwrap_or(&problem["node"]);
                let mut issue = problem.clone();
                issue["step"] = json!(step);
                issue["kind"] = json!(kind);
                for id in inventory::values(ids).iter().filter_map(Value::as_str) {
                    if let Some(range) = by_node.get(id) {
                        for row in &mut rows[range.clone()] {
                            if kind == "skipped_shared"
                                || problem.get("address").is_none_or(|a| a == &row["address"])
                            {
                                row["review"].as_array_mut().unwrap().push(issue.clone());
                            }
                        }
                    }
                }
            }
        }
        for row in &mut rows {
            if let Some(groups) =
                report["smokeping_ambiguous"].get(row["address"].as_str().unwrap())
            {
                row["review"].as_array_mut().unwrap().push(json!({
                    "step":step,"kind":"smokeping_ambiguous","groups":groups
                }));
            }
        }
    }
    let mut result = json!({});
    result["addresses"] = Value::Array(rows);
    result["reports"] = reports;
    result
}
