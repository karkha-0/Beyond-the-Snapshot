"""CICFlowMeter flows (DTL-IDS-5G column names) -> the 79 DTL features; +-inf and NaN become 0 (as encode_dtl.py)."""
import os, sys
import numpy as np, pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from encode_dtl import CIC_FEATURES, SNAKE2TITLE


def encode_frame(df):
    out = pd.DataFrame(index=df.index)
    for c in CIC_FEATURES:
        out[c] = pd.to_numeric(df[SNAKE2TITLE[c]], errors="coerce")
    return out.replace([np.inf, -np.inf], np.nan).fillna(0)
