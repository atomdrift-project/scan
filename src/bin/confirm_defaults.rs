//! Score both frozen model defaults on each compact report in an NDJSON stream.

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use anyhow::{Context, Result, ensure};
use clap::Parser;
use scan::model::{Classification, Model, model_default_level};

#[derive(Parser)]
struct Args {
    #[arg(long)]
    incumbent: PathBuf,
    #[arg(long)]
    candidate: PathBuf,
}

#[derive(serde::Deserialize)]
struct Input {
    row_id: u64,
    report: cleave::types::CompactReport,
}

#[derive(serde::Serialize)]
struct Output {
    row_id: u64,
    incumbent_fired: bool,
    candidate_fired: bool,
}

fn load(path: &std::path::Path) -> Result<Model> {
    let default = model_default_level(path)
        .with_context(|| format!("{} has no calibrated default", path.display()))?;
    Model::load(path, None, Some(default))
}

fn main() -> Result<()> {
    let args = Args::parse();
    let incumbent = load(&args.incumbent)?;
    let candidate = load(&args.candidate)?;
    let input = io::stdin().lock();
    let mut output = io::BufWriter::new(io::stdout().lock());
    for line in input.lines() {
        let row: Input = serde_json::from_str(&line?).context("read confirmation report")?;
        ensure!(
            !row.report.files.is_empty(),
            "row {} has no files",
            row.row_id
        );
        let model_fired = |model: &Model| {
            model
                .predict_report(&row.report)
                .map(|(decision, _, _)| decision.class == Classification::Hostile)
                .with_context(|| format!("score confirmation row {}", row.row_id))
        };
        serde_json::to_writer(
            &mut output,
            &Output {
                row_id: row.row_id,
                incumbent_fired: model_fired(&incumbent)?,
                candidate_fired: model_fired(&candidate)?,
            },
        )?;
        output.write_all(b"\n")?;
    }
    output.flush()?;
    Ok(())
}
