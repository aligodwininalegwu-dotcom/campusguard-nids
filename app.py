"""Vercel entry point for the public CampusGuard NIDS demo (synthetic data).

Vercel's Flask support looks for an `app` object in this file. Production
campus servers do not use it; they run `campusguard-nids server`."""

from campusguard_nids.demo_site import create_demo_app

app = create_demo_app()
