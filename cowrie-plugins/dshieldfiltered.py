"""SANS DShield submission, minus [honeypot_exclude] networks. Settings (userid, auth_key, batch_size) stay in
[output_dshield] with enabled = false; this plugin is [output_dshieldfiltered] enabled = true."""
from __future__ import annotations

from cowrie.output import dshield
from cowrie.output.excluded import is_excluded, networks


class Output(dshield.Output):
    def start(self):
        self._excluded = networks()
        super().start()

    def write(self, event):
        if is_excluded(self._excluded, event.get("src_ip")):
            return
        super().write(event)
