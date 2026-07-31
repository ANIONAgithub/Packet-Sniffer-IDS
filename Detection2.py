import warnings

import yara
import numpy as np
from sklearn.ensemble import IsolationForest
from collections import defaultdict, deque
import ipaddress
import struct
from datetime import datetime
import re
import hashlib
import zlib
from functools import lru_cache


class AdvancedPacketAnalyzer:
    def __init__(self, rule_path='valhalla-rules.yar'):
        # Optimized YARA rules loading
        self.yara_rules = self._compile_yara_rules(rule_path)

        # Memory-efficient data structures
        self.flow_stats = defaultdict(lambda: {
            'size': deque(maxlen=50),
            'interval': deque(maxlen=50),
            'count': 0,
            'last_time': None
        })
        self.mac_stats = defaultdict(lambda: {
            'frame_count': 0,
            'last_seen': None,
            'first_seen': None
        })

        # Threat intelligence with memory optimization
        self.suspicious_ips = set()
        self.tor_exit_nodes = set()
        self.suspicious_macs = set()

        # Encrypted traffic whitelist (common encrypted ports)
        self.encrypted_whitelist = {
            443, 993, 995, 465, 989, 990, 5061, 1194, 8443,
            5222, 5223, 5228, 5280, 5281, 853, 636, 563, 21
        }

        # Anomaly detection with optimized parameters
        self.anomaly_detector = IsolationForest(
            contamination=0.01,
            max_samples=256,
            n_estimators=100,
            random_state=42,
            verbose=0
        )

        # Thresholds and configuration
        self.entropy_threshold = 7.0
        self.trained = False
        self.baseline_period = 1000
        self.port_scan_threshold = 50
        self.port_scan_window = 60
        self.mac_flood_threshold = 1000
        self.packet_count = 0
        self.byte_freq = np.zeros(256, dtype=np.uint32)

    @lru_cache(maxsize=1024)
    def _compile_yara_rules(self, rule_path):
        try:
            return yara.compile(filepath=rule_path)
        except yara.Error as e:

            return yara.compile(source='rule dummy { condition: false }')

    def _parse_packet(self, packet_data):
        """Optimized packet parsing with memory reuse"""
        result = {
            'type': 'unknown',
            'src': None,
            'dst': None,
            'protocol': None,
            'port': None,
            'payload': packet_data,
            'src_mac': None,
            'dst_mac': None,
            'ether_type': None
        }

        if len(packet_data) < 14:
            return result

        # Ethernet header parsing
        eth_header = packet_data[:14]
        result.update({
            'src_mac': eth_header[6:12].hex(':'),
            'dst_mac': eth_header[0:6].hex(':'),
            'ether_type': struct.unpack('!H', eth_header[12:14])[0]
        })
        payload = packet_data[14:]

        # IPv4
        if result['ether_type'] == 0x0800 and len(payload) >= 20:
            ip_header = payload[:20]
            version = (ip_header[0] >> 4)
            ihl = (ip_header[0] & 0xF) * 4
            protocol = ip_header[9]
            result.update({
                'type': 'IPv4',
                'src': str(ipaddress.IPv4Address(payload[12:16])),
                'dst': str(ipaddress.IPv4Address(payload[16:20])),
                'protocol': protocol,
                'payload': payload[ihl:]
            })

            if protocol in [6, 17] and len(payload) >= ihl + 4:
                src_port, dst_port = struct.unpack('!HH', payload[ihl:ihl + 4])
                result['port'] = dst_port

        # IPv6
        elif result['ether_type'] == 0x86DD and len(payload) >= 40:
            next_header = payload[6]
            result.update({
                'type': 'IPv6',
                'src': str(ipaddress.IPv6Address(payload[8:24])),
                'dst': str(ipaddress.IPv6Address(payload[24:40])),
                'protocol': next_header,
                'payload': payload[40:]
            })

            if next_header in [6, 17] and len(payload) >= 48:
                src_port, dst_port = struct.unpack('!HH', payload[40:44])
                result['port'] = dst_port

        # ARP
        elif result['ether_type'] == 0x0806 and len(payload) >= 28:
            result['type'] = 'ARP'

        else:
            result['type'] = 'Ethernet'

        return result

    def _calculate_entropy(self, data):
        """Optimized entropy calculation using numpy"""
        if not data or len(data) < 16:
            return 0.0

        self.byte_freq.fill(0)
        np.add.at(self.byte_freq, np.frombuffer(data, dtype=np.uint8), 1)

        probs = self.byte_freq[self.byte_freq > 0] / len(data)
        return -np.sum(probs * np.log2(probs))

    def _detect_encrypted_traffic(self, payload):
        """Advanced encrypted traffic detection with protocol awareness"""
        if not payload or len(payload) < 8:
            return (False, "Too small to analyze")

        # Protocol detection
        protocol = self._identify_protocol(payload)
        if protocol:
            return protocol

        # Entropy analysis
        entropy = self._calculate_entropy(payload)
        if len(payload) > 128 and entropy > self.entropy_threshold:
            return (True, "High entropy payload")

        return (False, "No encryption detected")

    @lru_cache(maxsize=256)
    def _identify_protocol(self, payload_prefix):
        """Cached protocol identification (uses first 64 bytes for cache key)"""
        prefix = payload_prefix[:64] if len(payload_prefix) >= 64 else payload_prefix

        # TLS/SSL
        if len(prefix) > 5 and prefix[0] == 0x16 and prefix[5] == 0x01:
            return (True, "TLS Handshake")

        # SSH
        if prefix.startswith(b'SSH-'):
            return (True, "SSH")

        # VPN protocols
        if len(prefix) > 16:
            if prefix[0] == 0x01 and prefix[1] == 0x00:  # WireGuard
                return (True, "WireGuard VPN")
            if prefix[:8] == b'OpenVPN':
                return (True, "OpenVPN")

        return None

    def _extract_features(self, packet_meta):
        """Optimized feature extraction with fixed-size arrays"""
        features = np.zeros(5, dtype=np.float32)  # Fixed size for memory efficiency

        payload = packet_meta.get('payload', b'')
        features[0] = len(payload)
        features[1] = self._calculate_entropy(payload)

        if packet_meta.get('type') in ['IPv4', 'IPv6']:
            flow_key = f"{packet_meta.get('src', '')}-{packet_meta.get('dst', '')}"
            flow = self.flow_stats[flow_key]

            if flow['size']:
                features[2] = np.mean(flow['size'])
                features[3] = np.std(flow['size']) if len(flow['size']) > 1 else 0
                features[4] = np.mean(flow['interval']) if flow['interval'] else 0

        return features.reshape(1, -1)

    def _check_behavioral_anomalies(self, packet_meta):
        """Optimized behavioral analysis"""
        current_time = datetime.now()

        # IP-based anomalies
        if packet_meta['type'] in ['IPv4', 'IPv6']:
            src_ip = packet_meta['src']

            if src_ip not in self.flow_stats:
                self.flow_stats[src_ip]['first_seen'] = current_time
                self.flow_stats[src_ip]['connections'] = set()

            if packet_meta.get('port'):
                self.flow_stats[src_ip]['connections'].add(packet_meta['port'])
                if len(self.flow_stats[src_ip]['connections']) > self.port_scan_threshold:
                    time_window = (current_time - self.flow_stats[src_ip]['first_seen']).total_seconds()
                    if time_window < self.port_scan_window:
                        return "PortScan detected"

        # MAC-based anomalies
        elif packet_meta['type'] == 'Ethernet':
            src_mac = packet_meta['src_mac']
            self.mac_stats[src_mac]['frame_count'] += 1

            # Track new MACs in last minute
            new_macs = sum(1 for mac, stats in self.mac_stats.items()
                           if (current_time - stats['first_seen']).total_seconds() < 60)
            if new_macs > self.mac_flood_threshold:
                return "MAC flooding detected"

        return None

    def update_flow_stats(self, packet_meta):
        """Optimized flow statistics update"""
        current_time = datetime.now()

        if packet_meta['type'] in ['IPv4', 'IPv6']:
            flow_key = f"{packet_meta['src']}-{packet_meta['dst']}"
            flow = self.flow_stats[flow_key]

            if flow['last_time']:
                interval = (current_time - flow['last_time']).total_seconds()
                flow['interval'].append(interval)

            flow['size'].append(len(packet_meta['payload']))
            flow['count'] += 1
            flow['last_time'] = current_time

        elif packet_meta['type'] == 'Ethernet':
            mac_key = packet_meta['src_mac']
            if not self.mac_stats[mac_key]['first_seen']:
                self.mac_stats[mac_key]['first_seen'] = current_time
            self.mac_stats[mac_key]['frame_count'] += 1
            self.mac_stats[mac_key]['last_seen'] = current_time

    # def train_anomaly_detector(self):
    #     """Batch training with memory efficiency"""
    #     if self.packet_count < self.baseline_period or self.trained:
    #         return
    #
    #     print("Training anomaly detector...")
    #     features = []
    #
    #     # Process flows in chunks
    #     for flow in self.flow_stats.values():
    #         if flow['count'] > 10:
    #             features.append([
    #                 np.mean(flow['size']) if flow['size'] else 0,
    #                 np.std(flow['size']) if len(flow['size']) > 1 else 0,
    #                 np.mean(flow['interval']) if flow['interval'] else 0,
    #                 flow['count']
    #             ])
    #
    #     # Train if we have enough samples
    #     if len(features) >= 100:
    #         self.anomaly_detector.fit(features)
    #         self.trained = True
    #         # print(f"Training complete with {len(features)} samples")


    def train_anomaly_detector(self):
        """Batch training with memory efficiency"""
        if self.packet_count < self.baseline_period or self.trained:
            return

        print("Training anomaly detector...")
        features = []

        # Process flows in chunks
        for flow in self.flow_stats.values():
            if flow['count'] > 10:
                features.append([
                    np.mean(flow['size']) if flow['size'] else 0,
                    np.std(flow['size']) if len(flow['size']) > 1 else 0,
                    np.mean(flow['interval']) if flow['interval'] else 0,
                    flow['count']
                ])

        # Train if we have enough samples
        if len(features) >= 100:
            try:
                # Convert warnings to exceptions for this block
                with warnings.catch_warnings():
                    warnings.filterwarnings('error', category=UserWarning)

                    self.anomaly_detector.fit(features)
                    self.trained = True
                    print(f"Training complete with {len(features)} samples")

            except UserWarning as uw:
                # Handle the specific max_samples warning
                if "max_samples" in str(uw):
                    print(f"Adjusted training: {str(uw)}")
                    # Retry with adjusted parameters
                    self.anomaly_detector.max_samples = min(256, len(features))
                    self.anomaly_detector.fit(features)
                    self.trained = True
                else:
                    print(f"Warning during training: {str(uw)}")

            except Exception as e:
                print(f"Error during anomaly detector training: {str(e)}")
                self.trained = False


    def scan_packet(self, packet_data):
        """Optimized packet scanning pipeline"""
        self.packet_count += 1
        results = {
            'packet_type': 'unknown',
            'yara': [],
            'anomaly': None,
            'encrypted': False,
            'encryption_info': None,
            'behavioral': None,
            'threat_intel': None,
            'deep_inspection': None
        }

        # Parse packet (memory efficient)
        packet_meta = self._parse_packet(packet_data)
        results['packet_type'] = packet_meta['type']

        # Update statistics
        self.update_flow_stats(packet_meta)

        # Train periodically
        if not self.trained and self.packet_count % 100 == 0:
            self.train_anomaly_detector()

        # 1. Encrypted traffic detection (fast path first)
        enc_result = self._detect_encrypted_traffic(packet_meta['payload'])
        if isinstance(enc_result, tuple):
            results['encrypted'], results['encryption_info'] = enc_result

        # 2. YARA scanning (skip if encrypted and not suspicious)
        if not results['encrypted'] or packet_meta.get('port') not in self.encrypted_whitelist:
            try:
                yara_matches = self.yara_rules.match(data=packet_meta['payload'], fast=True)
                results['yara'] = [match.rule for match in yara_matches]
            except Exception as e:
                print(f"YARA scan error: {e}")

        # 3. Behavioral analysis
        results['behavioral'] = self._check_behavioral_anomalies(packet_meta)

        # 4. Threat intelligence
        if packet_meta['type'] in ['IPv4', 'IPv6'] and packet_meta['src']:
            if packet_meta['src'] in self.suspicious_ips:
                results['threat_intel'] = "Known malicious IP"
            elif packet_meta['src'] in self.tor_exit_nodes:
                results['threat_intel'] = "TOR exit node"

        # 5. Anomaly detection (only if trained)
        if self.trained:
            features = self._extract_features(packet_meta)
            anomaly_score = self._calculate_anomaly_score(features)
            if anomaly_score < -0.5:
                results['anomaly'] = f"Network anomaly (score: {anomaly_score:.2f})"

        # 6. Deep inspection for suspicious encrypted traffic
        if results['encrypted'] and packet_meta.get('port') not in self.encrypted_whitelist:
            results['deep_inspection'] = self._deep_inspect(packet_meta)

        return results

    def _calculate_anomaly_score(self, features):
        """Optimized anomaly scoring"""
        if not self.trained:
            return 0
        return self.anomaly_detector.decision_function(features)[0]

    def _deep_inspect(self, packet_meta):
        """Memory-efficient deep inspection"""
        payload = packet_meta.get('payload', b'')
        inspection = {
            'entropy': self._calculate_entropy(payload),
            'size': len(payload),
            'port': packet_meta.get('port', 0),
            'is_whitelisted': packet_meta.get('port', 0) in self.encrypted_whitelist
        }

        # Add pattern analysis if payload is large enough
        if len(payload) >= 32:
            inspection['pattern_variation'] = self._check_pattern_variation(payload)

        return inspection

    def _check_pattern_variation(self, payload, chunk_size=16):
        """Efficient pattern variation analysis"""
        unique_chunks = set()
        for i in range(0, min(len(payload), 256), chunk_size):
            unique_chunks.add(hash(payload[i:i + chunk_size]))
        return len(unique_chunks) / (min(len(payload), 256) / chunk_size)


# Global instance with optimized memory usage
packet_analyzer = AdvancedPacketAnalyzer()


def scan_packet_with_yara(packet_data):
    """Optimized wrapper function"""
    return packet_analyzer.scan_packet(packet_data)