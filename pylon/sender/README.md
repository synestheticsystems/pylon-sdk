# Send jobs directly to Pylon

`koinon-pylon-sender` is a Rust direct sender library for pairing with Pylon, listing
permitted devices, sending print jobs and reading scales. It signs every job with your
application's persistent key. No registry or login is needed.

In Pylon, open **Sharing → Add computer**, select the devices to share, then choose
**Create invitation** and **Copy invitation**. The invitation can be claimed once and
expires after one day. Keep it private: the first application to claim it gains access
to those devices. Use **Remove access** in Sharing to withdraw that access later.

## Try the example

From a checkout of this repository, run the [command-line example](examples/direct.rs):

```sh
cargo run --locked -p koinon-pylon-sender --example direct -- pair
# Paste the invitation at the prompt; it does not enter shell history.
cargo run --locked -p koinon-pylon-sender --example direct -- devices
cargo run --locked -p koinon-pylon-sender --example direct -- print DEVICE_ID order-1042 label.pdf
```

The last command **prints the supplied PDF**. Use a device ID from the device listing.
The example saves its identity and pairings in `.pylon-sender/`; keep that directory
private, back it up, and exclude it from source control. Set `PYLON_SENDER_STATE` to use
another directory. Only one process may open the directory at a time.

To disable relays in the example, set `PYLON_LOCAL_ONLY=1`. If multicast discovery is
unavailable, set `PYLON_STATION_ADDRESS` to Pylon's UDP address, such as
`192.168.1.20:12345`. With several paired stations, set `PYLON_STATION` to the chosen
endpoint key. These environment variables configure the example; use `Options` and
`Sender::with_options` to configure networking in your own application.

## Use the library

Add `koinon-pylon-sender` from this Git repository, pin its revision in your manifest,
and use Tokio for the async runtime. Pair once, list the shared devices, and send a job
to the printer your user chooses:

```rust,no_run
use koinon_pylon_sender::{MimeType, PrintJob, Sender};

# async fn example(invitation: &str, pdf: &[u8]) -> Result<(), Box<dyn std::error::Error>> {
let mut sender = Sender::open("./sender-state", "My application").await?;
let station = sender.pair(invitation).await?; // Only on first setup.
let devices = sender.devices(&station).await?;
// Choose an appropriate printer from devices.devices in your application's UI.
# let chosen_printer = devices.devices[0].id.parse()?;
let report = sender.print(&station, PrintJob {
    id: "order-1042".into(),
    device: chosen_printer,
    name: "Shipping label".into(),
    format: MimeType::new("application/pdf")?,
    copies: 1.try_into()?,
}, pdf).await?;
println!("{:?}", report.state);
sender.close().await;
# Ok(()) }
```

On later starts, retrieve the pairing from `sender.stations()` instead of claiming an
invitation again. A station record holds public identifiers, not the signing key. It
only works with the application identity that paired it. `sender.weigh(&station, device)`
returns the scale's value and readiness status. A disconnected or unsupported device
is reported by Pylon; the library does not assume that every listed device is usable.

The sender uses local mDNS to find Pylon and can reach it through encrypted relays when
a direct network path is unavailable. `Options::local_only` disables relay use. The
connection remains end-to-end encrypted between your application and Pylon.

## Job outcomes and retries

Choose a stable job ID before calling `print`, and retain it with the original document
and metadata. The library sends once; it never retries a print automatically.

- `BeforeSend`: this operation did not send its request.
- `Refused`: Pylon returned a reason such as a closed grant or unsupported device.
- `OutcomeUnknown`: transmission began but a trustworthy answer did not arrive. A print
  may already have happened. Retry only the same job ID, content and metadata, so Pylon
  can apply its journal's duplicate protection. Creating a new ID can print twice.
- A `JobReport` is a journal result, not a blanket success indication. Inspect its
  `state` and `failure`; `Accepted` is not the same as a completed physical print.

Cancelling the Rust future after transmission also leaves the outcome unknown. Keep
the job record even when your own application times out. The sender keeps no document
queue and does not persist job IDs for you. The document limit is 48 MiB.

On Unix, the sender creates a mode-0700 directory and mode-0600 key/pairing files.
On other platforms, protect the directory with the current user's filesystem ACL.
If pairing succeeds but saving its grant fails, the error says so explicitly. Preserve
the sender directory, remove the existing application approval in Pylon's Sharing tab,
then create a fresh invitation and pair again. A lost pairing reply can also leave an
approval on Pylon: inspect Sharing before retrying. A fresh invitation by itself does
not replace an existing approval of the same sender key.

## Validation

```sh
cargo test --locked -p koinon-pylon-sender --all-targets
```
