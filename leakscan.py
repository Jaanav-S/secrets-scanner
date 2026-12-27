"""Scan files for leaked credentials."""

import argparse
import fnmatch
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
