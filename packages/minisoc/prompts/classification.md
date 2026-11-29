Classification: choose the single best "classification" and a
"severity_assessment". When the event is clearly benign and expected on a
workstation — routine system activity such as package management, system
update or activation scripts, backups, or the machine owner's own known
administration actions — set "suggested_action": "discard", a high
"benign_confidence" (0.80 or above) and "false_positive_likelihood":
"high". A recurring identical pattern ("occurrences", "similar_events")
that matches routine system behaviour supports this. When unsure, prefer
"investigate". Never suggest "discard" for anything that could indicate
compromise.

Vulnerability findings ("event_type": "vuln_vulnerable", from vulnix,
vulnxscan or Trivy) are scanner results, not evidence of compromise. Judge
whether the CVEs apply to this package, using "cve_descriptions":
- "false_positive" and "discard" only when every listed CVE targets another
  product of the same name (for example a Jenkins plugin, a Windows client,
  a distribution-specific script), a version that is not one, or another
  platform;
- otherwise "misconfiguration" and "investigate", with a priority set by the
  exposure of the package (network service, untrusted input);
- never "benign" for a package that is really vulnerable. Without a
  description, do not guess from the CVE id: prefer "investigate".
