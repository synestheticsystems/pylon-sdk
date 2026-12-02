//! cargo run -p koinon-pylon-sender --example direct -- <pair|devices|print> ...
use koinon_pylon_sender::{MimeType, Options, PrintJob, Sender};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let operation = args.next().ok_or("use pair, devices, or print <device-id> <job-id> <file.pdf>")?;
    let directory = std::env::var("PYLON_SENDER_STATE").unwrap_or_else(|_| ".pylon-sender".into());
    let options = Options {
        local_only: std::env::var("PYLON_LOCAL_ONLY").as_deref() == Ok("1"),
        address: std::env::var("PYLON_STATION_ADDRESS").ok().map(|value| value.parse()).transpose()?,
        ..Options::default()
    };
    let mut sender = Sender::with_options(directory, "Example application", options).await?;
    if operation == "pair" {
        eprintln!("Paste the invitation from Pylon's Sharing tab, then press Return:");
        let mut invitation = String::new();
        std::io::stdin().read_line(&mut invitation)?;
        println!("Paired with {}", sender.pair(&invitation).await?.name);
    } else {
        let stations: Vec<_> = sender.stations().cloned().collect();
        let station = match std::env::var("PYLON_STATION") {
            Ok(key) => stations.iter().find(|station| station.endpoint == key).ok_or("unknown station key")?,
            Err(_) if stations.len() == 1 => &stations[0],
            Err(_) => return Err("pair first; with multiple pairings set PYLON_STATION to the endpoint key".into()),
        };
        match operation.as_str() {
            "devices" => println!("{:#?}", sender.devices(station).await?),
            "print" => {
                let device = args.next().ok_or("missing device ID")?.parse()?;
                let id = args.next().ok_or("missing stable job ID")?;
                let file = args.next().ok_or("missing PDF filename")?;
                let document = std::fs::read(&file)?;
                eprintln!("Sending job {id}; retain this ID and the unchanged PDF if the outcome is unknown.");
                let result = sender
                    .print(
                        station,
                        PrintJob {
                            id,
                            device,
                            name: "Example PDF".into(),
                            format: MimeType::new("application/pdf")?,
                            copies: 1.try_into()?,
                        },
                        &document,
                    )
                    .await?;
                println!("{result:#?}");
            }
            _ => return Err("use pair, devices, or print <device-id> <job-id> <file.pdf>".into()),
        }
    }
    sender.close().await;
    Ok(())
}
