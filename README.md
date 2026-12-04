# CyberShield SOC — authentication investigation lab

A local educational security monitoring application built with Python, SQLite, HTML, CSS and JavaScript. No dependencies beyond Python 3.10+. No network scanning or external services. Uses fictional data and documentation IP addresses.

## Windows setup
1. Install Python from https://www.python.org/downloads/ if needed. Select Add Python to PATH.
2. Extract the ZIP. Open the CyberShield folder. Double-click Start_CyberShield.bat, or open Command Prompt in the folder and run `py app.py`.
3. The browser opens http://127.0.0.1:8765. Keep the terminal open. Ctrl+C stops the server.
4. The training case loads automatically. Expect 14 events, 10 failures, 3 alerts (2 high).

## Investigate
In Data & rules, change the threshold from 5 to 6 and click Run analysis. The two repeated-failure alerts disappear; the independent spray alert remains. Restore 5. Examine the timestamps and IP. Set a case to Investigating, add a note, and Save. Reload the demo to verify saved state. Export the JSON report. Only saved notes are exported.

## Architecture
CSV -> engine.parse (validation, UTC normalization, sorting) -> engine.detect (rolling time window, grouped by username and IP) -> local HTTP API -> browser dashboard. SQLite persists analyst notes and status by deterministic alert ID. `app.py` is the server, `engine.py` is detection logic, `index.html` is the interface, `sample.csv` is demo evidence, `test_engine.py` contains tests. Run `py -m unittest -v`.

## Detection rules
Medium: five failures for the same username and IP within ten minutes by default. High: a successful login after at least that many failures in the window. Success resets the failure sequence. A high alert is an investigation lead, not proof of compromise. Different usernames/IPs are tracked separately. The app suppresses repeated medium alerts until the count falls below the threshold or a success resets the sequence.

## Limitations
Batch CSV analysis, not live monitoring. No production authentication, threat intelligence or automated blocking. Detects a simple single-source multi-account pattern, not distributed password spraying, and does not confirm malicious IPs. Risk levels are educational heuristics. Local case database is unencrypted. Never use employer or customer logs without authorization. Do not expose the server to the network. Do not commit incidents.db or real logs to GitHub.

## Resume after personal testing and learning
CyberShield SOC | Python, SQLite, Security Log Analysis — Built with AI assistance and validated a local authentication-log analysis prototype with configurable detection rules, severity classification, incident tracking and report export. Use wording that accurately reflects your contribution.

## Version 2.0
The interface now has five workspaces: Overview, Investigation queue, Event explorer, Data & rules, and Analyst handbook. The expanded training scenario loads 14 events, 10 failed logins, and 3 alerts (2 high). The new possible password spraying rule detects four distinct accounts with failed attempts from one IP in the selected time window; it cannot establish that a common password was used. Source ranking and a per-minute chart summarize the loaded records. The explorer shows up to 1,000 matching records and the case evidence view shows up to 100 nearby source events. Export includes all loaded events and saved case notes. The original nine-event sample remains available for regression tests.

## Public repository checklist
Publish source and fictional CSVs only. Exclude databases, private logs, credentials and employer information. This is a local lab, not a hosted service. Run `python -m unittest -v` before publishing. AI-assisted implementation; review and validate before claiming personal authorship or implementation experience. No license is granted by default; repository owner should choose a license if desired.
