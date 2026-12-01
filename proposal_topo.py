from mininet.topo import Topo
from mininet.net import Mininet
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.node import RemoteController
from mininet.link import TCLink

BENIGN_1 = "10.0.0.1"
BENIGN_2 = "10.0.0.2"
VICTIM_IP = "10.0.0.3"
ATTACKER_IP = "10.0.0.4"


class MyTopo(Topo):
    def build(self):
        s1 = self.addSwitch('s1', protocols='OpenFlow13')
        s2 = self.addSwitch('s2', protocols='OpenFlow13')
        s3 = self.addSwitch('s3', protocols='OpenFlow13')

        h1 = self.addHost('h1', ip=BENIGN_1 + '/24', mac='00:00:00:00:00:01')
        h2 = self.addHost('h2', ip=BENIGN_2 + '/24', mac='00:00:00:00:00:02')
        h3 = self.addHost('h3', ip=VICTIM_IP + '/24', mac='00:00:00:00:00:03')
        h4 = self.addHost('h4', ip=ATTACKER_IP + '/24', mac='00:00:00:00:00:04')

        self.addLink(s1, s2)
        self.addLink(s1, s3)
        self.addLink(s2, h1)
        self.addLink(s2, h3)
        self.addLink(s3, h2)
        self.addLink(s3, h4)


def build_net(controller_ip='127.0.0.1', controller_port=6653):
    topo = MyTopo()
    return Mininet(topo=topo,
                   controller=lambda name: RemoteController(name, ip=controller_ip, port=controller_port),
                   link=TCLink)


if __name__ == '__main__':
    setLogLevel('info')

    topo = MyTopo()
    net = Mininet(topo=topo, controller=RemoteController, link=TCLink)

    net.start()

    CLI(net)

    net.stop()