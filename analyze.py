####     pyshark is used to process packets captured either from a file, or from live capture
###################################################################################################

import pyshark
import sys

#___________________________________________________________________________________________________
#
#       Constant values
#___________________________________________________________________________________________________
LOCAL_IP_24 = "10.42.0."

LARGE_PACKET_SIZE = 900

SECURITY_NONE = 0
SECURITY_QUIC = 1
SECURITY_TLS  = 2

TRAFFIC_UDP   = 0
TRAFFIC_TCP   = 1
TRAFFIC_RTSP  = 2

#___________________________________________________________________________________________________
#
#       Helper functions
#___________________________________________________________________________________________________

# Add the Value to the list of D[K], creating the empty list if needed
def add_to_dict_list(D, K, Value):
  if K not in D:
    D[K] = []
  if Value not in D[K]:
    D[K].append(Value)
  return
#--------------------------------------------------------------------------------------------------

# Print dictionary sorted by key
def dict_print_key_order(Dname, D):
  print("\n"+Dname+":")
  for k in sorted(D):
    print(k+"   ", end="")
    print(D[k])
  print()
  return
#--------------------------------------------------------------------------------------------------

def dict_print_unique_dst_ip(cam_IP_addr, D, d_RDNS, s_protocol):
  # FIrst get a dictionary of unique host destinations into 'U'
  U = {}
  for k in D:
    k_split = k.split("|")
    if k_split[0] == cam_IP_addr:
      U[k_split[2]] = k

  # Process any hosts that the camera sends to
  if len(U) > 0:
    print(f"Camera sent {s_protocol} to:")
    for dst in sorted(U):
      if dst in d_RDNS:
        print(f"  {dst:<16} {d_RDNS[dst]}")
      else:
        print(f"  {dst}")
  print()
  return

#--------------------------------------------------------------------------------------------------

# Find keys for top N of UDP or TCP traffic using the max of the encryption protocols
# We are interested in the top N, so collect 2*N to allow for combining entries that only have
# different ports. Traffic from those ports will be combined.

def get_top_N_traffic(D, N):
  # construct a N long list of value 0
  top_N = [ ]
  for i in range(2*N):
    top_N.append( ('', 0, []) )     # key, max_traffic. list of traffic

  # scan the given dictionaray "D" to build the sorted list
  # insert each each item if it is larger than the last element of the list
  for k in D:
    # Only interested in locally sourced traffic
    if  k.split('|')[0][0:len(LOCAL_IP_24)] != LOCAL_IP_24:            # e.g. "10.42.0."
      continue
    # Get the highest traffic protocol for this item
    protocol_max = max(D[k])
    # Is the max for this one larger than the smallest (last) on the top_2N list?
    if protocol_max > top_N[-1][1]:
      for i in range(2*N):
        if protocol_max > top_N[i][1]:
          del top_N[-1]                 # truncate the last element
          # Insert before this one by moving it and the rest of the list down
          top_N.insert(i, [k, protocol_max, D[k]])
          break          # done, proceed to next k in D


  # Now combine the top elements that have the same src_ip and dst_ip, but different ports
  l_item_used = []
  max_N = 2*N
  for i in range(max_N - 1):
    if i in l_item_used:
      continue                          # already seen, don't use it anymore
    for j in range(i+1, max_N):         # max_N may have been updated
      if top_N[j][0] == '':
        max_N = j
        break                           # end of list

      if (j not in l_item_used) and top_N[i][0].split("|")[2] == top_N[j][0].split("|")[2]:
        l_item_used.append(j)
        # add the results from j to i
        for n in [0, 1, 2]:
          top_N[i][2][n] += top_N[j][2][n]
        top_N[i][1] = max(top_N[i][2])

  # constrct the new list omitting items that have been combined into another item
  new_top_N = []
  for i in range(max(N, max_N)):
    if i not in l_item_used:
      new_top_N.append(top_N[i])

  return new_top_N
#--------------------------------------------------------------------------------------------------

#___________________________________________________________________________________________________
#
#      Main routine, invoked from the last line.
#___________________________________________________________________________________________________

def main():

  ##################################################################################################
  # Set default options

  # Initialization
  s_DHCP_router_address = ""
  l_Errors = []         # list of packet objects with errors
  d_packet_skipped = {} # key: packet.frame#, val: packet.frame_info
  d_MAC_by_IP = {}      # key: ip_address, val: MAC address
  d_DHCP_clients = {}   # key: packet.dhcp.hw_mac_addr val: [ hostname, class_id, ip_addr ]
  d_DNS = {}            # key: ip_src, val: [ qry_name, Address(es) ]

  traffic_type_name = [ "UDP", "TCP", "RTSP" ]
  security_type_name = [ "no", "QUIC", "TLS" ]

  l_traffic_large = [ {}, {}, {} ]      # dictionaries by TRAFFIC_ type
                        # key: src_host+src_port+dst_host+dst_port, val: [#bytes, #bytes_QUIC, #bytes_TLS]
  l_traffic       = [ {}, {}, {} ]      # dictionaries by TRAFFIC_ type

  # dummy entries of no traffic
  #                    k  max  by security_type [ none, QUIC, TLS ]
  top_traffic     = [ ['', 0, [ 0, 0, 0 ] ], ['', 0, [ 0, 0, 0 ] ], ['', 0, [ 0, 0, 0 ] ] ]

  verbose = False       # default
  pcapng_file_name = ''

  # Process command line options
  for arg in range(1, len(sys.argv)):
    if sys.argv[arg][0] == '-':                           # option?
      if sys.argv[arg][1] == 'v':
        verbose = True
      else:
        print(f"**** Error: unknown option: {sys.argv[arg]} ****")
        print("usage: py analyze.py [-v] file.pcapng")
        sys.exit(1)
    else:
      #   Get required argument:  packet input file
      pcapng_file_name = sys.argv[arg]
      cap = pyshark.FileCapture(pcapng_file_name)           # a list of pyshark packet objects
      # If not last argument, warn about the ignored arguments
      if arg != len(sys.argv) - 1:
        print(f"---- Warning: arguments after filename are ignored: {sys.argv[arg+1:]} ----\n")
        print("usage: py analyze.py [-v] file.pcapng")
      break

  if pcapng_file_name == '':
    print("usage: py analyze.py [-v] file.pcapng")
    sys.exit(1)


  # main loop begin
  for packet in cap:

    try:
      # Process packet types that are ignored (skips further checks)
      if hasattr(packet, "icmp") or hasattr(packet, "mdns") or \
            hasattr(packet, "stun") or hasattr(packet, "eapol") or \
            hasattr(packet, "ipv6") or hasattr(packet, "igmp") or hasattr(packet, "lldp") or \
            hasattr(packet, "ieee1905"):
        continue

      security_type = SECURITY_NONE
      if hasattr(packet, "quic"):
        security_type = SECURITY_QUIC
      elif hasattr(packet, "tls"):
        k = packet.ip.src+"|"+packet.tcp.srcport+"|"+packet.ip.dst+"|"+packet.tcp.dstport
        security_type = SECURITY_TLS

      # Process TCP early since these are common
      if hasattr(packet, 'tcp'):

        traffic_type = TRAFFIC_TCP
        if 'rtsp' in packet.frame_info.protocols:
          traffic_type = TRAFFIC_RTSP

        k = packet.ip.src+"|"+packet.tcp.srcport+"|"+packet.ip.dst+"|"+packet.tcp.dstport

        if 'len' in packet.tcp.field_names and int(packet.tcp.len) > LARGE_PACKET_SIZE:
          this_d = l_traffic_large[traffic_type]
          if k not in this_d:
            this_d[k] = [ 0, 0, 0 ]
          this_d[k][security_type]  += int(packet.tcp.len)

        elif 'len' in packet.tcp.field_names:
          this_d = l_traffic[traffic_type]
          if k not in this_d:
            this_d[k] = [ 0, 0, 0 ]
          this_d[k][security_type]  += int(packet.tcp.len)

        continue        # done with TCP packets

      # Process DNS requests and replies
      if hasattr(packet, 'dns'):
        if "flags_rcode" in packet.dns.field_names and int(packet.dns.flags_rcode) == 0:

          # The results will be a list with the query_name followed by address results
          l_result = []

          # collect a string with ALL the information
          pretty_printed = str(packet.dns)
          # Make a list of Addresses
          l_Addrs = pretty_printed.split("Address:")

          for i in range(1, len(l_Addrs)):
            S = l_Addrs[i].split()
            for j in range(3):
              if S[j][0].isdigit():                     # found numeric
                break
            l_result.append(S[j])                       # add this address

          l_result.sort()                               # sort to avoid duplication
          l_result.insert(0, packet.dns.qry_name)       # put query name at front
          if len(l_result) > 1:
            add_to_dict_list(d_DNS, packet.ip.dst, l_result)

        continue        # done with this packet

      # Process DHCP to get the local router address and collect assigned IP addresses
      if hasattr(packet, 'dhcp'):

        k = packet.dhcp.hw_mac_addr
        if 'option_hostname' in packet.dhcp.field_names:
          add_to_dict_list(d_DHCP_clients, k, packet.dhcp.option_hostname)

        if 'option_vendor_class_id' in packet.dhcp.field_names:
          add_to_dict_list(d_DHCP_clients, k, packet.dhcp.option_vendor_class_id)

        if packet.dhcp.ip_your != "0.0.0.0":
          add_to_dict_list(d_DHCP_clients, k, packet.dhcp.ip_your)

        if 'option_router' in packet.dhcp.field_names:
          s_DHCP_router_address = packet.dhcp.option_router

        continue        # done with this DHCP packet

      # UDP packets not handled above
      if hasattr(packet, 'udp'):
        # skip UDP broadcast packets (not ARP)
        if packet.ip.dst == "0.0.0.0" and packet.eth.dst_ig == "1":
          continue

        k = packet.ip.src+"|"+packet.udp.srcport+"|"+packet.ip.dst+"|"+packet.udp.dstport

        if 'payload' in packet.udp.field_names and len(packet.udp.payload) > LARGE_PACKET_SIZE:
          this_d = l_traffic_large[TRAFFIC_UDP]
          if k not in this_d:
            this_d[k] = [ 0, 0, 0 ]
          this_d[k][security_type]  += len(packet.udp.payload)

        elif 'payload' in packet.udp.field_names:
          this_d = l_traffic[TRAFFIC_UDP]
          if k not in this_d:
            this_d[k] = [ 0, 0, 0 ]
          this_d[k][security_type]  += len(packet.udp.payload)

        continue        # done with this UDP packet

      # This packet has data, but isn't TCP or UDP - wireshark calls it a "data fragment"
      # Observed preceding a UDP packet that presumably closes the fragment(s)
      elif hasattr(packet, 'data'):
        continue        # skip this packet

      elif hasattr(packet, 'arp'):
        if str(packet.arp.opcode) == "2":
          d_MAC_by_IP[packet.arp.src_proto_ipv4] = packet.arp.src_hw_mac
        continue        # done with this packet

      else:
        d_packet_skipped[ packet.frame_info.frame_number ] = packet.frame_info

    except AttributeError:
      # Packet may not have IPv4 layer (e.g., ARP, IPv6, etc.)
      l_Errors.append(packet)
      if len(l_Errors) >= 1 and len(l_Errors) < 3:
        print(f"Error in frame {packet.frame_info.number} skipped, protocols: {packet.frame_info.protocols}")
        print(packet)
      pass              # done with this packet

  # main loop end

  #--------------------------------------------------------------------------------------------------

  # Collect the highest traffic volume for each protocol
  for t in [ TRAFFIC_UDP, TRAFFIC_TCP, TRAFFIC_RTSP ]:
    top_traffic[t]  = get_top_N_traffic(l_traffic_large[t], 5)

  # ---- Do the verbose output ----
  if verbose:
    if len(l_Errors) > 0:
      print(f"**** {len(l_Errors)} packets encountered errors, frame numbers:")
      for i in range(len(l_Errors)):
        print(f"  {l_Errors[i].frame_info.number}, protocols: {l_Errors[i].frame_info.protocols}")

    if len(d_packet_skipped) > 0:
      print(f"{len(d_packet_skipped)} packets skipped, frame numbers:")
      for i in range(len(d_packet_skipped)):
        print(f"  {d_packet_skipped[i].frame_info.number}, protocols: {d_packet_skipped[i].frame_info.protocols}")

    print(f"DHCP_router_address: {s_DHCP_router_address}")
    print(f"d_DHCP---------------------------------------------------------------\n{d_DHCP_clients}")

    print(f"d_MAC_by_IP----------------------------------------------------------\n{d_MAC_by_IP}")

    if len(d_DNS) > 0:
      print(f"d_DNS----------------------------------------------------------------")
      for k in sorted(d_DNS):
        print(k+":")
        for i in range(len(d_DNS[k])):
          print(f"    {d_DNS[k][i]}")

    for t in [ TRAFFIC_UDP, TRAFFIC_TCP, TRAFFIC_RTSP ]:
      if top_traffic[t][0][1] > 0:
        print(f"\ntop {traffic_type_name[t]} traffic---------------------------------------------------------")
        for i in range(len(top_traffic[t])):
          k = top_traffic[t][i][0]
          if len(k) > 0:
            print(f"{k:<40} {top_traffic[t][i][2]}")            # print the src_addr|port|dst_addr|port counts

    # ---- End verbose output ----

  #--------------------------------------------------------------------------------------------------

  # ---- Process the data to produce the summary results ----

  # Camera IP address based on high volume traffic
  max_traffic = 0
  for t in [ TRAFFIC_UDP, TRAFFIC_TCP, TRAFFIC_RTSP ]:
    if top_traffic[t][0][1] > max_traffic:
      max_traffic_type = t
      max_traffic = top_traffic[t][0][1]
      security_type = top_traffic[t][0][2].index(top_traffic[t][0][1])     # index of security for max

  second_highest_traffic = -1
  for t in [ TRAFFIC_UDP, TRAFFIC_TCP, TRAFFIC_RTSP ]:
    if len(top_traffic[t]) > 1:
      if top_traffic[t][1][1] > second_highest_traffic:
        second_highest_traffic = top_traffic[t][1][1]


  # sample: src_ip      port dst_ip    port
  #         10.42.0.170|3702|10.42.0.1|54431
  cam_IP_addr = top_traffic[max_traffic_type][0][0].split("|")[0]        # first part is camera IP

  # Camera info from ARP and DHCP (if present), If not, say so,
  cam_MAC = 'Unknown'
  if cam_IP_addr in d_MAC_by_IP:
    cam_MAC = d_MAC_by_IP[cam_IP_addr]
  if cam_MAC in d_DHCP_clients:
    cam_DHCP_info = d_DHCP_clients[cam_MAC]

  print(f"\nCamera IP address by traffic volume sent from local network: {cam_IP_addr}")
  if second_highest_traffic > 0 and second_highest_traffic < 5:
    print(f"   Camera IP address low confidence factor (highest/second_highest) = {max_traffic/second_highest_traffic:.1f}")

  print(f"\nVideo data sent to: {top_traffic[max_traffic_type][0][0].split('|')[2]}")
  print(f"        sent using: {traffic_type_name[max_traffic_type]} with {security_type_name[security_type]} encryption\n")
  print(f"Camera MAC address: {cam_MAC}")
  if cam_MAC in d_DHCP_clients:
    print(f"Camera DHCP_info:   {cam_DHCP_info}")
  print()

  # Only do this in verbose mode (not particularly useful)
  if verbose:
  # DNS queries by camera
    for k in d_DNS:
      k_src_ip = k.split('|')[0]
      if k_src_ip == cam_IP_addr:
        print(f"DNS queries by camera:")
        for i in range(len(d_DNS[k])):
          print(f"  {d_DNS[k][i][0]:<50}: ", end="")
          for j in range(1, len(d_DNS[k][i])):
            print(f" {d_DNS[k][i][j]:<16}", end="")
          print()
    print()
  # end verbose mode DNS queries by camera

  # Generate Reverse DNS dictionary
  d_RDNS = {}
  for k in d_DNS:
    for l in d_DNS[k]:
      for i in range(1,len(l)):         # loop through list of addresses
        d_RDNS[l[i]] = l[0]             # first element in list is hostname
  # done

  # Camera traffic to hosts
  for t in [ TRAFFIC_UDP, TRAFFIC_TCP, TRAFFIC_RTSP ]:
    dict_print_unique_dst_ip(cam_IP_addr, l_traffic[t], d_RDNS, traffic_type_name[t])


#____________________________________________________________________________________________________________________

main()
