import sys
import time
import threading
import os

import numpy as np
from sklearn.cluster import KMeans

import metrics

def removeInfinite(features1, features2):
    return features1[np.isfinite(features2).all(1)]

def calculateElbowValue(data):
    """
    Calculate the Elbow Value of a data, which
    we use a reasonable, fast approximation of
    the number of clusters in a dataset.
    Replaces yellowbrick KElbowVisualizer which is incompatible with
    scikit-learn >= 1.6 (sklearn replaced _estimator_type with __sklearn_tags__).
    Computes elbow directly from KMeans inertia over k=1..7.
    """
    ks = range(1, 8)
    inertias = []
    for k in ks:
        km = KMeans(n_clusters=k, n_init=10, random_state=42)
        km.fit(data)
        inertias.append(km.inertia_)
    # Find elbow: index of maximum second derivative (curvature)
    inertias = np.array(inertias)
    deltas = np.diff(inertias)
    deltas2 = np.diff(deltas)
    elbow_idx = int(np.argmax(np.abs(deltas2))) + 2  # +2: offset for two diffs
    return elbow_idx

def reject_outliers(data, m = 2):
    """
    Drop any rows with columns that have outlier values.
    Any value that is >m standard deviations from the mean
    is considered an outlier.
    """
    d = np.abs(data - np.median(data))
    mdev = np.median(d)
    s = d/mdev if mdev else 0.
    return data[s<m]

def unique_values(data):
    """
    Convert unqiue categorical features to positive integers.
    """
    unique_field = data.unique()
    field_mapping = dict(zip(unique_field, range(len(unique_field))))
    data = data.replace(field_mapping)
    return data

def get_ordered_unique_values(data):
    """
    Get unqiue values in order of frequency.
    """

    data_value_counts = data.value_counts()
    data_list = data_value_counts.index.tolist()
    data_value_list = data_value_counts.values.tolist()

    return data_list, data_value_list

def rearrange_importance(df, metadata=None, target=None, importances=None):
    """
    Approximate feature importance (via InfoGain) and rearrange
    the features in increasing (approximate) importance.
    """
    if importances == None:
        info = metrics.InfoGainMetric()
        importances = info.apply_metric(df, metadata, target)
    cols = importances.keys()
    return df[cols]

def check_json(json):
    if "TimeBehaviourTest" in json.keys():
        return True
    return False

def save_dataframe(df, output_dir, filename, index=False):
    '''
    Save the DataFrame to a CSV file.

    Inputs:
    - output_dir (str): The directory where to save the file
    - filename (str): The name of the file
    '''

    # Check if the directory exists
    if not os.path.exists(output_dir):
        # If not, create it
        os.makedirs(output_dir)
    
    # Create the full file path
    file_path = os.path.join(output_dir, filename)
    
    # Save the DataFrame
    df.to_csv(file_path, index=index)
