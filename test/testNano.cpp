/**
 *  Test for the Nano (XNO) node-to-node protocol.
 *
 *  nano.pcap holds ten TCP connections to live-network Nano nodes, eight on
 *  the default port 7075 and two on port 31100: each carries a
 *  node_id_handshake query and the node's handshake reply. From the first
 *  payload on, 6 packets per connection are tagged as Nano.
 **/
#include "common.h"

TEST(NanoTest, Generic) {
    std::vector<uint> protocols;
    getProtocols("./pcaps/nano.pcap", protocols);
    EXPECT_EQ(protocols[PFWL_PROTO_L7_NANO], (uint) 60);
}

TEST(NanoTest, NoFalsePositives) {
    const char* pcaps[] = {"./pcaps/bitcoin.pcap", "./pcaps/monero.pcap",
                           "./pcaps/ethereum.pcap", "./pcaps/git.pcap"};
    for (const char* pcap : pcaps) {
        std::vector<uint> protocols;
        getProtocols(pcap, protocols);
        EXPECT_EQ(protocols[PFWL_PROTO_L7_NANO], (uint) 0) << pcap;
    }
}
