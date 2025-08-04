use boring::symm::decrypt;
use boring::symm::encrypt;
use boring::symm::Cipher;
use clap::Parser;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::UdpSocket;
use tokio_tun::result::Result;
use tokio_tun::Tun;
use tokio_tun::TunBuilder;

#[derive(Parser, Debug)]
pub struct Args {
    #[arg(short, long, default_value = "70.0.0.1")]
    pub tun_ip: IpAddr,
    #[arg(short, long, default_value = "37000")]
    pub udp_port: u16,
    #[arg(short, long)]
    pub remote_ip: SocketAddr,
    #[arg(short, long, default_value = "tun_test")]
    pub device_name: String,
    #[arg(short, long, default_value = "false")]
    pub encrypt: bool,
}

pub fn create_tun_device(
    address: IpAddr, name: &str,
) -> tokio_tun::result::Result<Tun> {
    let address = match address {
        IpAddr::V4(addr) => addr,
        IpAddr::V6(_) => panic!("IPv6 not supported for TUN device."),
    };
    let tun = TunBuilder::new()
        .tap(false)
        .packet_info(false)
        .mtu(1200)
        .up()
        .netmask(Ipv4Addr::new(255, 255, 255, 0));
    let tun = tun.name(name).address(address);
    let tun = tun.try_build()?;
    Ok(tun)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let tun = create_tun_device(args.tun_ip, &args.device_name).unwrap();
    let bind_addr: SocketAddr =
        format!("0.0.0.0:{}", args.udp_port).parse().unwrap();
    let udp = UdpSocket::bind(bind_addr).await.unwrap();
    let (mut ipr, mut ips) = tokio::io::split(tun);

    let key = [0; 16];
    let iv = Some(&key[..]);
    let cipher = Cipher::aes_128_cbc();
    dbg!(&args);
    loop {
        let mut udp_recv_buf = [0; 1500];
        let mut ip_recv_buf = [0; 1500];
        let u = udp.recv(&mut udp_recv_buf);
        let i = ipr.read(&mut ip_recv_buf);
        tokio::select! {
            Ok(mut size) = u => {
                if args.encrypt {
                    let plaintext = decrypt(cipher, &key, iv, &udp_recv_buf[..size]).unwrap();
                    udp_recv_buf[..plaintext.len()].copy_from_slice(&plaintext);
                    size = plaintext.len();
                }
                ips.write_all(&udp_recv_buf[..size]).await.unwrap();
            }
            Ok(mut size) = i => {
                if args.encrypt {
                    let ciphertext = encrypt(cipher, &key, iv, &ip_recv_buf[..size]).unwrap();
                    ip_recv_buf[..ciphertext.len()].copy_from_slice(&ciphertext);
                    size = ciphertext.len();
                }
                udp.send_to(&ip_recv_buf[..size], args.remote_ip).await.unwrap();
            }
        }
    }
}
