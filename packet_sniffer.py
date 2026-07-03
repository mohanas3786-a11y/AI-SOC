from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor
from threading import Lock
from time import sleep
from typing import Any, Deque, Dict, Optional

import numpy as np
import pandas as pd
from scapy.all import AsyncSniffer, IP, TCP, UDP, conf, get_if_list


MAX_FEATURE_BUFFER = 1000
MODEL_FEATURE_COLUMNS = [
    "packet_length",
    "protocol_type",
    "source_port",
    "destination_port",
    "tcp_flags",
]
PROTOCOL_TYPE_MAP = {"OTHER": 0, "TCP": 1, "UDP": 2}


feature_buffer: Deque[Dict[str, Any]] = deque(maxlen=MAX_FEATURE_BUFFER)
feature_buffer_lock = Lock()
packet_executor: Optional[ThreadPoolExecutor] = None
packet_executor_lock = Lock()


def get_packet_executor() -> ThreadPoolExecutor:
    global packet_executor
    with packet_executor_lock:
        if packet_executor is None:
            packet_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="packet-worker")
        return packet_executor


def resolve_capture_interface(preferred: str = "eth0") -> str:
    interfaces = get_if_list()
    if preferred in interfaces:
        return preferred
    return str(conf.iface)


def process_packet_async(packet: Any) -> None:
    protocol_type = "OTHER"
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    tcp_flags: Optional[str] = None

    if packet.haslayer(TCP):
        protocol_type = "TCP"
        tcp_layer = packet[TCP]
        source_port = int(tcp_layer.sport)
        destination_port = int(tcp_layer.dport)
        tcp_flags = str(tcp_layer.flags)
    elif packet.haslayer(UDP):
        protocol_type = "UDP"
        udp_layer = packet[UDP]
        source_port = int(udp_layer.sport)
        destination_port = int(udp_layer.dport)
    elif packet.haslayer(IP):
        protocol_type = str(packet[IP].proto)

    features = {
        "packet_length": len(packet),
        "protocol_type": protocol_type,
        "source_port": source_port,
        "destination_port": destination_port,
        "tcp_flags": tcp_flags,
    }

    with feature_buffer_lock:
        feature_buffer.append(features)


def enqueue_packet(packet: Any) -> None:
    get_packet_executor().submit(process_packet_async, packet)


def _encode_tcp_flags(tcp_flags: Optional[str]) -> int:
    if not tcp_flags:
        return 0
    try:
        return int(tcp_flags, 0)
    except (TypeError, ValueError):
        normalized_flags = str(tcp_flags).upper()
        flag_map = {
            "F": 0x01,
            "S": 0x02,
            "R": 0x04,
            "P": 0x08,
            "A": 0x10,
            "U": 0x20,
            "E": 0x40,
            "C": 0x80,
        }
        encoded_value = 0
        for flag in normalized_flags:
            encoded_value |= flag_map.get(flag, 0)
        return encoded_value


def _normalize_feature_row(feature: Dict[str, Any]) -> list[int]:
    return [
        int(feature.get("packet_length") or 0),
        PROTOCOL_TYPE_MAP.get(str(feature.get("protocol_type", "OTHER")).upper(), 0),
        int(feature.get("source_port") or 0),
        int(feature.get("destination_port") or 0),
        _encode_tcp_flags(feature.get("tcp_flags")),
    ]


def drain_feature_buffer(output_format: str = "numpy") -> pd.DataFrame | np.ndarray:
    with feature_buffer_lock:
        batch_size = len(feature_buffer)
        if batch_size == 0:
            if output_format == "dataframe":
                return pd.DataFrame(columns=MODEL_FEATURE_COLUMNS)
            return np.empty((0, len(MODEL_FEATURE_COLUMNS)), dtype=np.uint32)

        rows = [_normalize_feature_row(feature_buffer.popleft()) for _ in range(batch_size)]

    batch_array = np.asarray(rows, dtype=np.uint32)

    if output_format == "dataframe":
        return pd.DataFrame(batch_array, columns=MODEL_FEATURE_COLUMNS, copy=False)
    if output_format == "numpy":
        return batch_array
    raise ValueError("output_format must be 'numpy' or 'dataframe'")


def consume_feature_buffer_every_second(output_format: str = "numpy"):
    while True:
        yield drain_feature_buffer(output_format=output_format)
        sleep(1)


def start_packet_sniffer(interface: Optional[str] = None) -> AsyncSniffer:
    capture_interface = interface or resolve_capture_interface()
    sniffer = AsyncSniffer(iface=capture_interface, prn=enqueue_packet, store=False)
    setattr(sniffer, "capture_interface", capture_interface)
    sniffer.start()
    return sniffer


def stop_packet_sniffer(sniffer: AsyncSniffer) -> None:
    global packet_executor
    sniffer.stop()
    with packet_executor_lock:
        if packet_executor is not None:
            packet_executor.shutdown(wait=True, cancel_futures=False)
            packet_executor = None


if __name__ == "__main__":
    active_sniffer = start_packet_sniffer()
    print(f"Capturing on interface: {active_sniffer.capture_interface}")

    try:
        active_sniffer.join()
    except KeyboardInterrupt:
        stop_packet_sniffer(active_sniffer)
        print(f"Captured feature rows: {len(feature_buffer)}")
