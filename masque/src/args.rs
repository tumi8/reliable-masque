use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;

use clap::Args;
use clap::Parser;
use clap::Subcommand;
use clap::ValueEnum;
use url::Url;

use crate::layered_encryption::EncryptMode;
use crate::session::connect_udp::QuicAwareProxyingMode;
use crate::tasks::QuicAwareInfo;
// We set it to a rather large value and let PMTU discovery do its job.
pub const MAX_DATAGRAM_SIZE: usize = 1500;

pub trait HttpQuicConfigProvider {
    fn get_quic_config(&self) -> quiche::Config;
    fn get_h3_config(&self) -> quiche::h3::Config;
}

#[derive(Args, Debug, Clone)]
pub struct CommonArgs {
    /// Idle time in milliseconds before closing the connection due to
    /// inactivity
    #[arg(short, long, default_value_t = 0)]
    pub idle_timeout: u64,
    /// Activate pacing on the UDP socket
    #[arg(long, default_value_t = false)]
    pub pacing: bool,
    /// Enable multipath support up to the number of paths
    #[arg(long, default_value_t = 1)]
    pub initial_max_paths: u64,
    /// Maximum number of active Connection IDs
    #[arg(long, default_value_t = 2)]
    pub active_connection_id_limit: u64,
    #[arg(long, default_value = "false")]
    /// Use Stream capsules instead of H3 datagrams
    pub capsules: bool,

    #[arg(long)]
    pub layered: bool,

    #[arg(long, default_value = "false")]
    pub fec: bool,
}

impl HttpQuicConfigProvider for CommonArgs {
    fn get_quic_config(&self) -> quiche::Config {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();

        // *CAUTION*: this should not be set to `false` in production!!!
        config.verify_peer(false);
	config.discover_pmtu(false);
        config.set_max_idle_timeout(self.idle_timeout);
        config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE);
	//config.set_ack_delay_exponent(2);
        config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE);
        config.set_initial_max_data(10_u64.pow(8));
        config.set_initial_max_stream_data_bidi_local(10_u64.pow(8));
        config.set_initial_max_stream_data_bidi_remote(10_u64.pow(8));
        config.set_initial_max_stream_data_uni(10_u64.pow(8));
        config.set_initial_max_streams_bidi(100);
        config.set_initial_max_streams_uni(100);
        config.set_disable_active_migration(true);
	config.set_max_connection_window(10_u64.pow(8));
	config.set_max_stream_window(10_u64.pow(8));
        config.verify_peer(false);
        config.enable_dgram(true, 1000, 1000);
	config.set_active_connection_id_limit(self.active_connection_id_limit);
        config.set_initial_max_path_id(self.initial_max_paths);
	config.set_cc_algorithm_name("cubic").unwrap();
	config.enable_hystart(false);

	config.set_fec(self.fec);

	if self.layered {
	    config.set_max_send_udp_payload_size(MAX_DATAGRAM_SIZE - 50);
	    config.set_max_recv_udp_payload_size(MAX_DATAGRAM_SIZE - 50);
	}

        config
    }

    fn get_h3_config(&self) -> quiche::h3::Config {
        quiche::h3::Config::new().unwrap()
    }
}

#[derive(Clone, Debug, ValueEnum)]
pub enum QuicAwareModeArg {
    Disabled,
    Normal,
    AesCbcHash,
    AesCbcSample,
    AesHctr2,
}

impl From<QuicAwareModeArg> for QuicAwareInfo {
    fn from(value: QuicAwareModeArg) -> Self {
        match value {
            QuicAwareModeArg::Disabled =>
                QuicAwareInfo::Proxying(QuicAwareProxyingMode::Disabled),
            QuicAwareModeArg::Normal =>
                QuicAwareInfo::Proxying(QuicAwareProxyingMode::Normal),
            QuicAwareModeArg::AesCbcHash =>
                QuicAwareInfo::Layered(EncryptMode::AesCbcHash),
            QuicAwareModeArg::AesCbcSample =>
                QuicAwareInfo::Layered(EncryptMode::AesCbcSample),
            QuicAwareModeArg::AesHctr2 =>
                QuicAwareInfo::Layered(EncryptMode::AesHctr2),
        }
    }
}

#[derive(Parser, Debug, Clone)]
pub struct ClientArgs {
    #[arg(long)]
    /// A list of local proxy socket addresses to bind to
    pub proxies_src: Vec<SocketAddr>,
    
    #[arg(short, long)]    
    /// A list of connect udp proxies to use
    pub proxies_dst: Vec<SocketAddr>,

    #[arg(long)]
    /// List where these proxies should connect to
    pub udp_proxy_to: Option<SocketAddr>,

    #[arg(short, long)]
    /// A list of server addresses to use
    pub server_addresses: Vec<Url>,
    /// What QUIC-aware proxying mode to use
    #[arg(short, long, default_value = "disabled")]
    pub quic_aware_proxying: QuicAwareModeArg,

    #[arg(short, long, required = true, num_args = 1..)]
    /// Specify addresses to be used instead of the unspecified address.
    /// Non-routable addresses will lead to connectivity issues.
    pub addresses: Vec<SocketAddr>,

    #[command(subcommand)]
    pub command: ClientCommand,

    /// Common arguments to configure QUIC. Used for server and client.
    #[command(flatten)]
    pub common_args: CommonArgs,

}

#[derive(Subcommand, Debug, Clone)]
pub enum ClientCommand {
    /// Use connect-UDP to connect to a destination address and allow sending
    /// and receiving messages in the command line. Requires at least one proxy.
    ConnectUDP {
        /// The destination address (ip address + port) to connect to
        destination: SocketAddr,
    },
    /// Use connect-IP to build a tunnel to using a TUN device.
    ConnectIP {
        /// detach stdin and run until cancelled
        #[arg(short, long)]
        detach: bool,
        /// maximum transmission unit of the created TUN device
        #[arg(short, long, default_value = "1200")]
        mtu: i32,
        /// The address to request for the virtual network
        /// The server might want to ignore this request and does so in the
        /// current implementation
        #[arg(default_value = "192.168.0.10")]
        requested_address: IpAddr,
    },
    /// Use connect-Ethernet to build a tunnel to using a TAP device.
    ConnectEthernet {
        /// detach stdin and run until cancelled
        #[arg(short, long)]
        detach: bool,
        /// maximum transmission unit of the created TUN device
        #[arg(short, long, default_value = "1200")]
        mtu: i32,
    },

    /// Connect the the URL with HTTP/3 and get the specified path.
    Http3Get {
        /// URL to download from.
        url: Url,
    },
    /// Tear down the proxy chain directly after creation
    TearDown,
}

impl HttpQuicConfigProvider for ClientArgs {
    fn get_quic_config(&self) -> quiche::Config {
        let mut config = self.common_args.get_quic_config();
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        config
    }

    fn get_h3_config(&self) -> quiche::h3::Config {
        self.common_args.get_h3_config()
    }
}

impl ClientArgs {
    pub fn get_quic_aware_info(&self) -> QuicAwareInfo {
        self.quic_aware_proxying.clone().into()
    }
}

#[derive(Parser, Debug, Clone)]
pub struct ServerArgs {
    /// Addresses to listen on
    #[arg(short, long, default_value = "0.0.0.0:4433")]
    pub listen: Vec<SocketAddr>,
    /// Path to the certificate file
    #[arg(short, long, default_value = "cert.crt")]
    pub cert: String,
    /// Path to the key file
    #[arg(short, long, default_value = "cert.key")]
    pub key: String,
    #[arg(long, default_value = "false")]
    pub no_retry: bool,
    /// The ipv4 address used for the connect-ip virtual private network with
    /// mask /24
    #[arg(long, default_value = "70.0.0.1")]
    pub ip_addr: Ipv4Addr,
    #[command(flatten)]
    pub common_args: CommonArgs,
}

fn map_cert_result(result: Result<(), quiche::Error>) {
    match result {
        Ok(_) => {},
        Err(quiche::Error::TlsFail) => {
            panic!("Invalid certificate or key path");
        },
        Err(e) => {
            panic!("Failed to load certificate: {:?}", e);
        },
    }
}

impl HttpQuicConfigProvider for ServerArgs {
    fn get_quic_config(&self) -> quiche::Config {
        let mut config = self.common_args.get_quic_config();
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .unwrap();
        map_cert_result(config.load_cert_chain_from_pem_file(self.cert.as_str()));
        map_cert_result(config.load_priv_key_from_pem_file(self.key.as_str()));
        config
    }

    fn get_h3_config(&self) -> quiche::h3::Config {
        self.common_args.get_h3_config()
    }
}
