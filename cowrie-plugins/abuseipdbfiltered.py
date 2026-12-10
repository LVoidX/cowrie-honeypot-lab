"""AbuseIPDB reporting, minus [honeypot_exclude] networks. Settings (api_key, tolerance_*, dump_path) stay in
[output_abuseipdb] with enabled = false; this plugin is [output_abuseipdbfiltered] enabled = true."""
from __future__ import annotations

from cowrie.output import abuseipdb
from cowrie.output.excluded import is_excluded, networks


class Output(abuseipdb.Output):
    def start(self):
        self._excluded = networks()
        super().start()

    def write(self, event):
        if is_excluded(self._excluded, event.get("src_ip")):
            return
        super().write(event)
