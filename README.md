# Network Attack Evidence Reconstruction

Run
    pip install -r requirements.txt
    python nare.py sample --truth truth.csv     # made-up demo logs
    zeek -C -r capture.pcap                     # on your own PCAP, in an empty folder
    python nare.py path/to/that/folder
Open report.html.

Flow: parse -> detect -> correlate -> report -> evaluate (one section each in nare.py).

Links: Hard = same uid. Strong = DNS answer later contacted by the same client. Uncertain = same host, neighbouring alerts within 60 s.

Truth file: CSV with header rule_id,uid, written by you from the PCAP's published analysis, not copied from the tool's output.

Limits: thresholds are untuned starting points; R5 counts ports over the whole capture; only IPv4/IPv6 answers are linked; sample results say nothing about real accuracy.
