"""Vercel entry point for the public CampusGuard NIDS demo (synthetic data)."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from campusguard_nids.demo_site import create_demo_app  # noqa: E402

app = create_demo_app()
