//! The adapter's process: read the plugin's key, then answer the core until stopped.

use std::process::ExitCode;
use std::sync::Arc;

use lemonfiber_adapter_kit::credential::UpstreamAccount;
use lemonfiber_adapter_kit::web::Web;
use nzbhydra2_adapter::adapter::{kit, ADDRESS};
use nzbhydra2_adapter::nzbhydra2::Nzbhydra2;

#[tokio::main]
async fn main() -> ExitCode {
    lemonfiber_adapter_kit::run(
        ADDRESS,
        std::env::args().skip(1),
        |said| eprintln!("nzbhydra2-adapter: {said}"),
        |settings, key| async move {
            let web = Web::new().map_err(|why| format!("no HTTP client could be made: {why}"))?;
            let account = UpstreamAccount::in_directory(&settings.configuration);
            let nzbhydra2 = Nzbhydra2::new(Arc::new(web), settings.upstream, Arc::new(account));
            Ok(kit(key, Arc::new(nzbhydra2)))
        },
    )
    .await
}
