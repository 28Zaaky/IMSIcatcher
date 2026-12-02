#!/usr/bin/env python3
"""Detection evasion - AIMSICD countermeasures"""

from dataclasses import dataclass
from typing import List, Optional, Dict
from enum import Enum
import random


class ThreatLevel(Enum):
    """Detection risk level"""
    LOW = 1      # Unlikely to trigger detection
    MEDIUM = 2   # May trigger some apps
    HIGH = 3     # Will trigger AIMSICD
    CRITICAL = 4 # Definitely detected


class DetectionVector(Enum):
    """What triggers detection"""
    LAC_JUMP = "lac_jump"
    SIGNAL_ANOMALY = "signal_strength"
    SILENT_SMS = "silent_sms"
    NO_NEIGHBORS = "missing_neighbors"
    NO_CIPHER = "no_encryption"
    UNKNOWN_CELL = "not_in_ocid"


@dataclass
class EvasionConfig:
    """Configuration for evasion techniques"""
    # LAC migration
    gradual_lac_change: bool = True
    lac_change_steps: int = 3
    lac_change_interval: int = 30  # seconds

    # Signal management
    max_signal_dbm: int = -60  # Don't go stronger than this
    signal_variance: int = 5   # Add random variance

    # SMS selection
    prefer_standard_sms: bool = True  # Avoid Type-0 when possible
    use_class2_sms: bool = False      # SIM storage SMS (less suspicious)

    # Fake neighbor cells (anti-AIMSICD)
    broadcast_fake_neighbors: bool = True
    num_fake_neighbors: int = 4

    # GSM 03.20 cipher algorithms
    enable_a51: bool = True   # A5/1: weak but common
    enable_a53: bool = False  # A5/3: KASUMI-based


@dataclass
class OperationRisk:
    """Risk assessment for an operation"""
    operation: str
    threat_level: ThreatLevel
    detection_vectors: List[DetectionVector]
    recommendations: List[str]


class DetectionAnalyzer:
    """Detection risk analyzer (AIMSICD heuristics)"""

    def __init__(self, config: EvasionConfig = None):
        self.config = config or EvasionConfig()

    def analyze_lac_change(self, old_lac: int, new_lac: int,
                           time_delta: int) -> OperationRisk:
        """Analyze LAC change risk (AIMSICD LAC/CID Consistency)"""

        vectors = []
        recs = []

        lac_diff = abs(new_lac - old_lac)

        if lac_diff > 0 and time_delta < 60:
            # Sudden LAC change
            vectors.append(DetectionVector.LAC_JUMP)
            recs.append(f"Use gradual LAC change over {self.config.lac_change_steps} steps")
            threat = ThreatLevel.HIGH

        elif lac_diff > 1000:
            # Large LAC jump (different region)
            vectors.append(DetectionVector.LAC_JUMP)
            recs.append("Large LAC delta suspicious without physical movement")
            threat = ThreatLevel.MEDIUM

        else:
            threat = ThreatLevel.LOW

        return OperationRisk(
            operation=f"LAC change {old_lac} -> {new_lac}",
            threat_level=threat,
            detection_vectors=vectors,
            recommendations=recs
        )

    def analyze_signal_strength(self, dbm: int) -> OperationRisk:
        """Analyze signal risk (AIMSICD Monitor Signal Strength)"""

        vectors = []
        recs = []

        if dbm > -50:
            # Extremely strong - definitely suspicious
            vectors.append(DetectionVector.SIGNAL_ANOMALY)
            recs.append(f"Reduce TX power. Target: {self.config.max_signal_dbm} dBm max")
            threat = ThreatLevel.CRITICAL

        elif dbm > -60:
            # Strong - may trigger
            vectors.append(DetectionVector.SIGNAL_ANOMALY)
            recs.append("Consider reducing TX power slightly")
            threat = ThreatLevel.MEDIUM

        elif dbm > -70:
            threat = ThreatLevel.LOW

        else:
            threat = ThreatLevel.LOW
            recs.append("Signal adequate but check coverage area")

        return OperationRisk(
            operation=f"Broadcast at {dbm} dBm",
            threat_level=threat,
            detection_vectors=vectors,
            recommendations=recs
        )

    def analyze_sms_type(self, sms_class: int, tp_pid: int) -> OperationRisk:
        """Analyze SMS type risk (AIMSICD silent SMS via logcat)"""

        vectors = []
        recs = []

        # Type-0 SMS (TP-PID = 0x40)
        if tp_pid == 0x40:
            vectors.append(DetectionVector.SILENT_SMS)
            recs.append("Type-0 SMS detected by AIMSICD logcat scraping")
            recs.append("Use standard SMS if content delivery not needed")
            threat = ThreatLevel.HIGH

        # MWI (Message Waiting Indicator)
        elif tp_pid in [0xC0, 0xC1, 0xC2, 0xC3]:
            vectors.append(DetectionVector.SILENT_SMS)
            recs.append("MWI SMS type flagged by detection apps")
            threat = ThreatLevel.MEDIUM

        # WAP Push
        elif sms_class == 1 and tp_pid == 0x00:
            # Could be WAP push - check content
            threat = ThreatLevel.LOW

        else:
            # Standard SMS
            threat = ThreatLevel.LOW

        return OperationRisk(
            operation=f"SMS class={sms_class} TP-PID=0x{tp_pid:02X}",
            threat_level=threat,
            detection_vectors=vectors,
            recommendations=recs
        )

    def analyze_neighbor_list(self, num_neighbors: int,
                               arfcns: List[int]) -> OperationRisk:
        """Analyze neighbor list (AIMSICD Neighboring Cell Info)"""

        vectors = []
        recs = []

        if num_neighbors == 0:
            vectors.append(DetectionVector.NO_NEIGHBORS)
            recs.append("Broadcast fake neighbor list in SI5")
            recs.append("Real BTS always have neighbors")
            threat = ThreatLevel.HIGH

        elif num_neighbors < 3:
            vectors.append(DetectionVector.NO_NEIGHBORS)
            recs.append("Add more fake neighbors for realism")
            threat = ThreatLevel.MEDIUM

        else:
            threat = ThreatLevel.LOW

        # Check ARFCN validity
        valid_arfcns = [a for a in arfcns if 0 <= a <= 124 or 512 <= a <= 885]
        if len(valid_arfcns) < len(arfcns):
            recs.append("Some ARFCNs outside valid GSM bands")

        return OperationRisk(
            operation=f"Neighbor list: {num_neighbors} cells",
            threat_level=threat,
            detection_vectors=vectors,
            recommendations=recs
        )

    def analyze_ciphering(self, cipher_mode: str) -> OperationRisk:
        """Analyze ciphering (AIMSICD Ciphering via RIL)"""

        vectors = []
        recs = []

        cipher_upper = cipher_mode.upper()

        if cipher_upper in ['NONE', 'A5/0', 'A50']:
            vectors.append(DetectionVector.NO_CIPHER)
            recs.append("No encryption - highly suspicious")
            recs.append("Enable A5/1 minimum in osmo-bsc.cfg")
            threat = ThreatLevel.CRITICAL

        elif cipher_upper in ['A5/1', 'A51']:
            # A5/1 is weak but normal for many networks
            threat = ThreatLevel.LOW

        elif cipher_upper in ['A5/3', 'A53']:
            # A5/3 is strong - looks legitimate
            threat = ThreatLevel.LOW
            recs.append("A5/3 good choice - looks like real operator")

        else:
            threat = ThreatLevel.MEDIUM
            recs.append(f"Unknown cipher mode: {cipher_mode}")

        return OperationRisk(
            operation=f"Ciphering: {cipher_mode}",
            threat_level=threat,
            detection_vectors=vectors,
            recommendations=recs
        )

    def full_assessment(self, bts_config: Dict) -> List[OperationRisk]:
        """
        Full detection risk assessment for BTS config
        """

        risks = []

        # Signal strength
        if 'tx_power' in bts_config:
            risks.append(self.analyze_signal_strength(bts_config['tx_power']))

        # Neighbors
        neighbors = bts_config.get('neighbors', [])
        risks.append(self.analyze_neighbor_list(len(neighbors),
                                                 [n.get('arfcn', 0) for n in neighbors]))

        # Ciphering
        cipher = bts_config.get('cipher', 'A5/1')
        risks.append(self.analyze_ciphering(cipher))

        return risks


class EvasionManager:
    """Manage evasion techniques during operation"""

    def __init__(self, config: EvasionConfig = None):
        self.config = config or EvasionConfig()
        self.analyzer = DetectionAnalyzer(config)

    def generate_fake_neighbors(self, our_arfcn: int) -> List[Dict]:
        """Generate realistic fake neighbors (GSM band structure)"""

        neighbors = []

        # Determine band from our ARFCN
        if our_arfcn <= 124:
            # GSM 900 primary
            band_arfcns = list(range(1, 125))
        elif 512 <= our_arfcn <= 885:
            # GSM 1800
            band_arfcns = list(range(512, 886))
        else:
            band_arfcns = list(range(1, 125))  # Default to 900

        # Remove our ARFCN
        band_arfcns = [a for a in band_arfcns if a != our_arfcn]

        # Select random neighbors
        num_neighbors = self.config.num_fake_neighbors
        selected = random.sample(band_arfcns, min(num_neighbors, len(band_arfcns)))

        for arfcn in selected:
            neighbors.append({
                'arfcn': arfcn,
                'bsic': random.randint(0, 63),
                'rxlev': random.randint(-90, -70)  # Weaker than us
            })

        return neighbors

    def adjust_signal_strength(self, target_dbm: int) -> int:
        """
        Adjust signal strength with variance to avoid static pattern
        """

        # Clamp to max
        if target_dbm > self.config.max_signal_dbm:
            target_dbm = self.config.max_signal_dbm

        # Add variance
        variance = random.randint(-self.config.signal_variance,
                                   self.config.signal_variance)

        return target_dbm + variance

    def select_sms_type(self, need_delivery_report: bool,
                        silent: bool = False) -> Dict:
        """
        Select optimal SMS type to minimize detection
        """

        if silent and not self.config.prefer_standard_sms:
            # Type-0 requested and allowed
            return {
                'tp_pid': 0x40,
                'tp_dcs': 0x00,
                'class': 0,
                'warning': 'Type-0 detectable by AIMSICD'
            }

        elif self.config.use_class2_sms:
            # Class 2 = SIM storage (less suspicious)
            return {
                'tp_pid': 0x00,
                'tp_dcs': 0x12,  # Class 2
                'class': 2,
                'warning': None
            }

        else:
            # Standard SMS (Class 1)
            return {
                'tp_pid': 0x00,
                'tp_dcs': 0x11,  # Class 1
                'class': 1,
                'warning': None
            }

    def generate_gradual_lac_change(self, old_lac: int,
                                     new_lac: int) -> List[Dict]:
        """Generate gradual LAC change sequence"""

        if not self.config.gradual_lac_change:
            return [{'lac': new_lac, 'delay': 0}]

        steps = self.config.lac_change_steps
        interval = self.config.lac_change_interval

        lac_diff = new_lac - old_lac
        step_size = lac_diff / steps

        sequence = []
        for i in range(1, steps + 1):
            intermediate_lac = int(old_lac + (step_size * i))
            sequence.append({
                'lac': intermediate_lac,
                'delay': interval * i
            })

        return sequence


def print_risk_report(risks: List[OperationRisk]):
    """Print formatted risk report"""

    print("\n" + "=" * 60)
    print("DETECTION RISK ASSESSMENT")
    print("=" * 60)

    threat_colors = {
        ThreatLevel.LOW: "",
        ThreatLevel.MEDIUM: "[!]",
        ThreatLevel.HIGH: "[!!]",
        ThreatLevel.CRITICAL: "[!!!]"
    }

    for risk in risks:
        color = threat_colors.get(risk.threat_level, "")
        print(f"\n{color} {risk.operation}")
        print(f"   Threat: {risk.threat_level.name}")

        if risk.detection_vectors:
            print(f"   Vectors: {', '.join(v.value for v in risk.detection_vectors)}")

        if risk.recommendations:
            print("   Recommendations:")
            for rec in risk.recommendations:
                print(f"     - {rec}")

    print("\n" + "=" * 60)


if __name__ == '__main__':
    # Test assessment
    analyzer = DetectionAnalyzer()

    test_config = {
        'tx_power': -55,
        'neighbors': [],
        'cipher': 'A5/0'
    }

    risks = analyzer.full_assessment(test_config)
    print_risk_report(risks)

    # Test SMS analysis
    sms_risk = analyzer.analyze_sms_type(0, 0x40)
    print_risk_report([sms_risk])
