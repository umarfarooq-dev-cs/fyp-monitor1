# Project Viva Preparation

## 1. What does the project do?

It monitors approved college-network devices from a separate server, records reachability and performance observations, applies explainable rules to identify likely faults, and presents the results through a web dashboard.

## 2. Why is monitoring installed on a separate server?

A separate monitoring server can continuously check the network without requiring a monitoring application to be installed on every workstation. It stores observations centrally and provides one dashboard for operators.

## 3. Why use ICMP?

ICMP Echo Requests provide a simple way to test whether a target responds over the network. The system records sent and received packet counts so packet loss can be calculated.

## 4. Why use a 120-second server polling interval?

A moderate polling interval reduces unnecessary network and server load while still providing periodic visibility. The value can be adjusted according to the lab and monitoring requirements. The browser refresh interval is separate.

## 5. Why confirm a fault across multiple polls?

A single missed reply may be temporary. Requiring repeated observations helps reduce false alarms caused by transient packet loss or short delays.

## 6. What is explainable rule-based diagnosis?

The system evaluates explicit conditions and associates a detected condition with evidence, a probable cause, a severity and a recommended action. An operator can inspect why a fault was raised instead of receiving only an unexplained status.

## 7. How is network health calculated?

Network health = online logical devices / total logical devices × 100.

For example, if 6 of 11 devices are online, health is 54.5%.

## 8. How is packet loss calculated?

Packet loss (%) = (packets sent − packets received) / packets sent × 100.

If no packets were sent, packet loss is unavailable because the denominator is zero.

## 9. How is latency calculated?

Latency is averaged from successful replies. If there are no successful replies, the system displays an unavailable value instead of reporting zero milliseconds.

## 10. What are Precision, Recall and F1?

- Precision measures how many detected faults were correct.
- Recall measures how many expected faults were detected.
- F1 combines Precision and Recall into one balanced score.
- Accuracy measures the share of all correct classifications.

These metrics require controlled test results with known expected states.

## 11. Explain TP, FP, TN and FN.

- True Positive: a fault was expected and detected.
- False Positive: no fault was expected, but the system reported one.
- True Negative: no fault was expected and none was reported.
- False Negative: a fault was expected but the system did not detect it.

## 12. Why is SNMP optional?

The current monitoring baseline uses ICMP and configured service checks. SNMP can provide additional device telemetry, but it requires compatible devices and secure read-only configuration. It is not required for the core monitoring workflow.

## 13. What are the project limitations?

Some rules require switch/router telemetry or client lease information that may not yet be available in the lab. Optional DHCP and SNMP checks also depend on suitable tools and device configuration. Automated tests do not replace live EVE-NG validation.

## 14. Does the system automatically repair faults?

No. It diagnoses conditions and recommends actions. An administrator performs and verifies the repair.
