from mininet.topo import Topo
from mininet.net import Mininet
from mininet.cli import CLI
from mininet.log import setLogLevel
from mininet.node import OVSController
from mininet.node import RemoteController
from mininet.node import Node
from mininet.link import TCLink

class linuxRouter(Node):
    def config(self, **param):
        super(linuxRouter, self).config(**param)
        self.cmd('sysctl net.ipv4.ip_forward=1')

    def terminate(self):
        self.cmd('sysctl net.ipv4.ip_forwarding=0')
        super(linuxRouter, self).terminate()



class MyTopo(Topo):
    def build(self):
        r1 = self.addNode('r1', cls=linuxRouter, ip='10.0.1.1/24')
        r2 = self.addNode('r2', cls=linuxRouter, ip='10.0.2.2/24')

        h1 = self.addHost('h1', ip='10.0.1.10/24', defaultRoute='via 10.0.1.1')
        h2 = self.addHost('h2', ip='10.0.3.10/24', defaultRoute='via 10.0.3.1')

        s1 = self.addSwitch('s1')
        s2 = self.addSwitch('s2')

        self.addLink(h1, s1)
        self.addLink(s1, r1, intfName2='r1-eth1', params2={'ip':'10.0.1.1/24'})
        self.addLink(r1, r2, intfName1='r1-eth2', intfName2='r2-eth1', params1={'ip':'10.0.2.1/24'}, params2={'ip':'10.0.2.2/24'}, bw=100, delay='20ms')
        self.addLink(r2, s2, intfName1='r2-eth2', params1={'ip':'10.0.3.1/24'})
        self.addLink(s2,h2)



if __name__ == '__main__':
    setLogLevel('info')

    topo = MyTopo()
    net = Mininet(topo=topo, controller=RemoteController, link=TCLink)

    net.start()

    net['r1'].cmd('ip route add 10.0.3.0/24 via 10.0.2.2')
    net['r2'].cmd('ip route add 10.0.1.0/24 via 10.0.2.1')

    CLI(net)

    net.stop()