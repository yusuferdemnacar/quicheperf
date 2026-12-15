use std::{collections::HashMap, net::IpAddr};

use etherparse::IpHeaders;

use crate::server::ClientId;

/// Which client each tunnel address belongs to.
#[derive(Default)]
pub struct Routes {
    clients: HashMap<IpAddr, ClientId>,
}

impl Routes {
    /// Remembers that a packet's source address belongs to the client that sent it.
    /// Client ids count up, so the newest client keeps an address that several use.
    pub fn learn(&mut self, packet: &[u8], client_id: ClientId) {
        let Some((source, _)) = addresses(packet) else {
            return;
        };
        let owner = self.clients.entry(source).or_insert(client_id);
        if *owner < client_id {
            warn!("{} moves from client {} to {}", source, owner, client_id);
            *owner = client_id;
        }
    }

    /// The client that a packet's destination address belongs to.
    pub fn lookup(&self, packet: &[u8]) -> Option<ClientId> {
        let (_, destination) = addresses(packet)?;
        self.clients.get(&destination).copied()
    }

    pub fn retain(&mut self, is_connected: impl Fn(ClientId) -> bool) {
        self.clients.retain(|_, client_id| is_connected(*client_id));
    }
}

/// An IP packet's source and destination address.
fn addresses(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let (header, _) = IpHeaders::from_slice(packet).ok()?;
    Some(match header {
        IpHeaders::Ipv4(ip, _) => (ip.source.into(), ip.destination.into()),
        IpHeaders::Ipv6(ip, _) => (ip.source.into(), ip.destination.into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    use etherparse::PacketBuilder;

    const SERVER: [u8; 4] = [11, 0, 0, 1];
    const UE_1: [u8; 4] = [11, 0, 0, 2];
    const UE_2: [u8; 4] = [11, 0, 0, 3];

    fn packet(source: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(source, destination, 64)
            .udp(1000, 2000)
            .write(&mut packet, &[])
            .unwrap();
        packet
    }

    #[test]
    fn each_client_gets_the_packets_to_its_address() {
        let mut routes = Routes::default();
        routes.learn(&packet(UE_1, SERVER), 0);
        routes.learn(&packet(UE_2, SERVER), 1);

        assert_eq!(routes.lookup(&packet(SERVER, UE_1)), Some(0));
        assert_eq!(routes.lookup(&packet(SERVER, UE_2)), Some(1));
        assert_eq!(routes.lookup(&packet(SERVER, [11, 0, 0, 4])), None);
    }

    #[test]
    fn the_newest_client_keeps_an_address_until_it_is_gone() {
        let mut routes = Routes::default();
        for client_id in [0, 1, 0] {
            routes.learn(&packet(UE_1, SERVER), client_id);
        }
        assert_eq!(routes.lookup(&packet(SERVER, UE_1)), Some(1));

        routes.retain(|client_id| client_id == 0);
        assert_eq!(routes.lookup(&packet(SERVER, UE_1)), None);

        routes.learn(&packet(UE_1, SERVER), 0);
        assert_eq!(routes.lookup(&packet(SERVER, UE_1)), Some(0));
    }
}
