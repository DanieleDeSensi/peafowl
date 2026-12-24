/*
 * nano.c
 *
 * Inspector for the node-to-node protocol of the Nano (XNO) network
 * (TCP, default port 7075 on the live network).
 *
 * Every message starts with an 8 byte header, see
 * https://github.com/nanocurrency/nano-node/blob/develop/nano/messages/message_header.hpp
 *
 *   [2] network id, big endian: 'R' followed by 'A' (dev), 'B' (beta),
 *       'C' (live) or 'X' (test), see nano/lib/networks.hpp
 *   [1] highest protocol version the sender speaks
 *   [1] protocol version the sender uses
 *   [1] lowest protocol version the sender accepts
 *   [1] message type, see nano/messages/message_type.hpp
 *   [2] extensions, little endian
 *
 * The header carries no length field and no magic beyond the network id,
 * so the version triple and the message type are checked as well.
 *
 * =========================================================================
 * Copyright (c) 2016-2019 Daniele De Sensi (d.desensi.software@gmail.com)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 * =========================================================================
 */
#include <peafowl/inspectors/inspectors.h>
#include <peafowl/peafowl.h>

#define PFWL_NANO_HEADER_LEN 8

static uint8_t isNanoNetwork(unsigned char id) {
  // 'A' dev, 'B' beta, 'C' live, 'X' test
  return id == 'A' || id == 'B' || id == 'C' || id == 'X';
}

static uint8_t isNanoMessageType(unsigned char type) {
  // 0x02 keepalive ... 0x08 frontier_req, 0x09 is no longer used,
  // 0x0a node_id_handshake ... 0x14 vote_relay_ack
  return (type >= 0x02 && type <= 0x08) || (type >= 0x0a && type <= 0x14);
}

uint8_t check_nano(pfwl_state_t *state, const unsigned char *app_data,
                   size_t data_length, pfwl_dissection_info_t *pkt_info,
                   pfwl_flow_info_private_t *flow_info_private) {
  if (data_length < PFWL_NANO_HEADER_LEN) {
    return PFWL_PROTOCOL_NO_MATCHES;
  }
  uint8_t version_max = app_data[2];
  uint8_t version_using = app_data[3];
  uint8_t version_min = app_data[4];
  if (app_data[0] == 'R' && isNanoNetwork(app_data[1]) &&
      version_min > 0 && version_min <= version_using &&
      version_using <= version_max && isNanoMessageType(app_data[5])) {
    return PFWL_PROTOCOL_MATCHES;
  }
  return PFWL_PROTOCOL_NO_MATCHES;
}
