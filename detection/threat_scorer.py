from utils.logger import setup_logger

logger = setup_logger(__name__)

SEV_RANK = {'Critical': 4, 'High': 3, 'Medium': 2, 'Low': 1}
RECS = {
    'brute_force':        'Enable account lockout policy. Block source IPs. Enable MFA.',
    'ransomware':         'DISCONNECT from network immediately. Do NOT reboot. Contact IR team.',
    'ransomware_exfil':   'DISCONNECT from network immediately. Do NOT reboot. Contact IR team.',
    'zero_day_behavioral':'Monitor closely. Collect forensic evidence. Consider isolating system.',
    'behavioral_anomaly': 'Investigate unusual activity. Review recent system changes.',
    'port_scan':          'Block the scanning IP in Windows Firewall. Review open ports.',
    'credential_theft':   'Change all passwords now. Review privileged accounts. Enable MFA.',
    'privilege_escalation':'Review user permissions. Audit privileged account activity.',
    'c2_communication':   'Block outbound connection. Kill process. Check for persistence.',
    'intrusion_chain':    'Lock accounts, kill suspect processes, block IPs, isolate if possible.',
    'malware_c2':         'Kill process and block IP address immediately. Re-image if confirmed.',
    'apt_persistence':    'Audit services and scheduled tasks. Remove unauthorized entries.',
    'default':            'Investigate the flagged activity and take appropriate action.',
}


class ThreatScorer:
    def score(self, event, sig_result, beh_result, anm_result=None):
        """Merge all detection results into a single scored threat dict."""
        hits = [r for r in [sig_result, beh_result, anm_result] if r and r.get('detected')]
        if not hits:
            return None

        # Highest severity wins
        best = max(hits, key=lambda x: SEV_RANK.get(x.get('severity', 'Low'), 1))
        confidence = min(99, best.get('confidence', 50) + (len(hits) - 1) * 5)
        threat_type = best.get('threat_type', 'unknown')
        rec = best.get('recommendation') or RECS.get(threat_type, RECS['default'])

        # Build a compact source label
        source_parts = [event.get('type', '')]
        for key in ('name', 'remote_ip', 'path', 'source'):
            val = event.get(key)
            if val:
                source_parts.append(str(val)[:40])
                break
        source = ' | '.join(filter(None, source_parts))

        return {
            'threat_type': threat_type,
            'severity':    best['severity'],
            'confidence':  confidence,
            'source':      source,
            'description': best.get('description', ''),
            'recommendation': rec,
            'methods':     [d.get('method', '') for d in hits],
            'raw_event':   event
        }
