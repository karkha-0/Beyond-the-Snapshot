"""Correction of the CIC-DDoS2019 UDPLag window, shared by the Argus and the CICFlowMeter labeling.

The UDPLag window of the schedule overlaps its neighbours. Split on the CSV clock (seconds of day):
  head    before SEG[day][0]  (01-12 13:06, 03-11 11:03)  tail of the preceding UDP flood -> PREV[day]
  middle  before SEG[day][1]  (01-12 13:29, 03-11 11:28)  the UDP-lag attack itself       -> dropped
  tail    the rest of the window                           onset of the SYN flood          -> Syn"""
import numpy as np

ATTACKER = "172.16.0.5"
SEG = {"01-12": (13 * 3600 + 6 * 60, 13 * 3600 + 29 * 60), "03-11": (11 * 3600 + 3 * 60, 11 * 3600 + 28 * 60)}
PREV = {"01-12": "DrDoS_UDP", "03-11": "UDP"}


def relabel(labels, tod_csv, day):
    a, b = SEG[day]
    new = labels.copy()
    m = labels == "UDPLag"
    new[m & (tod_csv < a)] = PREV[day]
    new[m & (tod_csv >= a) & (tod_csv < b)] = None
    new[m & (tod_csv >= b)] = "Syn"
    return new
