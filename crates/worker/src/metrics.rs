// SPDX-License-Identifier: MIT

use std::sync::OnceLock;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

static PROM_HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();

pub fn init_prometheus_recorder() -> Result<(), String> {
    if PROM_HANDLE.get().is_some() {
        return Ok(());
    }

    let handle = PrometheusBuilder::new()
        .install_recorder()
        .map_err(|e| e.to_string())?;
    let _ = PROM_HANDLE.set(handle);
    Ok(())
}

pub fn render_prometheus() -> Option<String> {
    PROM_HANDLE.get().map(|h| h.render())
}
