"""
Incidents are read, changed and written back as whole documents. Grouping, investigations and
analyst decisions now overlap in time, so each read-change-write holds this lock.
"""
import threading

STORE_LOCK = threading.RLock()
