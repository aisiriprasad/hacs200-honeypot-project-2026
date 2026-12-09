# hacs200-honeypot-project-2026

This project investigates how the actual or simulated presence of Nessus affects attacker behavior in a honeypot environment. Four containerized LXC honeypots were randomly assigned one of six configurations: Control, Banner Only, Footprint (with/without banner), and Installed (with/without banner). Attacker sessions were captured through a host-level MITM proxy. Bash and Python scripts automate container recycling, configuration selection, log parsing, and CSV extraction, with cron jobs handling log cleanup and scheduled reboots. A Slackbot (Waxbot) and Netdata provide monitoring and alerts. Analysis of 34,205 sessions using Kruskal-Wallis and ANOVA tests found no significant differences in command counts or session duration across configurations.


Final Research Paper: https://docs.google.com/document/d/1Mjvchx0C4G1eyalaj9h_6HtugU-9L1QaJkJNeP5nYig/edit?usp=sharing
