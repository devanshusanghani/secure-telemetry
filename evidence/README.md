# Evidence: captured traffic -> labeled sequence diagrams

Raw captures and logs go to `evidence/raw/` (git-ignored, may contain metadata
you do not want published). Only generated diagrams under `evidence/sequence/`
are committed. TLS is never disabled and no key log is ever written: the
diagrams show what an observer sees (TCP + TLS 1.3 handshake + encrypted
records) and the access log adds the route and status per connection.

## Recording one scenario on daily-server

```bash
mkdir -p evidence/raw evidence/sequence
sudo tcpdump -i lo -w evidence/raw/dealer.pcap 'tcp port 8443 or tcp port 9443' &   # start capture
#   ... run the scenario (e.g. the dealer takeover steps in docs/demo-runbook.md) ...
sudo pkill -INT -x tcpdump
journalctl -u st-api -u st-ingest -o cat --since -10min > evidence/raw/dealer.log
python3 tools/pcap_to_sequence.py --pcap evidence/raw/dealer.pcap --log evidence/raw/dealer.log \
    --out evidence/sequence/dealer --title "Dealer takeover attempt (test_acc_dealer_cannot_take_over)"
java -jar "$PLANTUML_JAR" -tsvg evidence/sequence/dealer/sequence.puml
```

Scenarios to record (each maps to an acceptance/pentest test id):
1. Gateway ingest over mTLS (A-ENG-45) — `tests/integration/test_gateway_to_ingest.py`
2. Owner login + TOTP + allowed read — `test_acc_owner_sees_all_current_signals`
3. Service allowed/denied signal — `test_acc_service_sees_only_service_signals`
4. Dealer takeover attempt — `test_kia_dealer_takeover_chain_fails`
5. Transfer offer/accept and old-owner denial — `test_acc_transfer_cuts_off_old_parties`
6. TLS 1.2 downgrade and plaintext refused — `deploy/smoke.sh`
