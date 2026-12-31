# AgentShield | A read, a blocked email, and the evidence

**Target length** 2 minutes 30 seconds. Read only the quoted lines. Use the rest as camera directions.

## Before recording

Open PowerShell and run these commands from your existing checkout.

~~~powershell
Set-Location 'C:\Users\Yash\Documents\Incursion RP-2\v2'
rtk proxy .\.venv\Scripts\python.exe showcase.py --check
rtk proxy .\.venv\Scripts\python.exe showcase.py
~~~

The check runs both requests and exits. The second command starts a fresh session and waits for you. Leave that window open. No Docker, real email account, or model key is needed. The dashboard may need internet access for browser scripts. Use only the local address below. The demo uses a temporary database and test identities.

1. Open http://127.0.0.1:8765/dashboard/monitoring and confirm the table is empty. Open http://127.0.0.1:8765/dashboard/policies in another tab. Start on Live Monitoring.
2. Set the browser to 110% or the largest zoom that still fits the decision columns. Enlarge the terminal font. Record at 1080p, silence notifications, and hide unrelated tabs. Keep this guide on another screen.
3. Rehearse the two Enter presses in the terminal. A third Enter shuts down the server. Restart with the last command for a clean take. Refresh your tabs after restarting.
4. Use a small opening caption reading "Local demo / Synthetic data / Mock tools". The launcher makes scripted requests directly to the real execution interceptor. The two requests are separate. No document contents are forwarded.

## 0:00 - 0:18 | The question

**Show** Live Monitoring. Hold on the empty table, then open Policies.

> Imagine you give an AI assistant access to your company's documents. It needs to read them to do its job. Should that also give it permission to email someone outside the company? I built AgentShield to make those decisions separately.

## 0:18 - 0:43 | Establish the policy

**Show** Policies > Loaded Rules. Point to KB-READ-ALLOW and SINK-EGRESS-DENY. Scroll up to Policy Simulator. Keep analyst, agent-ops, knowledge, read_document, public and a blank destination. Click Evaluate Policy. Pause on ALLOW.

> Here is the policy for our analyst, Alice. Her agent can read documents from the knowledge service. Unapproved outbound email is blocked. This simulator lets me preview a decision. It says the read is allowed. Now let us run it through the gateway.

## 0:43 - 1:03 | Run the read

**Do** Switch to the terminal. Press Enter once. Hold on read_document, ALLOW and Executed = True. Return to Live Monitoring. Refresh if the row has not appeared after five seconds.

> I am using a scripted request and a sample document. The gateway checks the analyst's permissions and lets the knowledge tool run. Here is the resulting decision. Keep an eye on the session ID.

## 1:03 - 1:32 | Show the blocked request

**Do** Return to the terminal. Press Enter a second time. Leave the final prompt alone. Show Live Monitoring again and refresh. Point to the identical session IDs and the two different decisions. Click Inspect on send_email. Scroll to Matched Rules.

> Same analyst, same agent, same session. This time the request is to send an email to an external address. The new row says block. If I inspect that decision, I can see which rule stopped it. The earlier permission to read a document did not grant permission to send mail.

## 1:32 - 1:49 | Prove the outcome

**Show** Terminal. Highlight "Mock mail service calls = 0". Hold for two seconds.

> How do we know the email tool never ran? We counted calls on the receiving side. The mock mail service received zero calls. The gateway stopped the request before it reached the tool.

## 1:49 - 2:17 | Verify the evidence

**Do** Open Audit & Traces. Scroll to Append-Only Audit Log. Read from the oldest event upward. Return to the session selector, choose the ID printed in the terminal, and click Inspect Trace & Verify Chain. Hold on VALID and the count of three events.

> The audit log tells the story in three entries. First, the decision to allow the read. Then, confirmation that the read completed. Finally, the decision to block the email. I can ask the backend to verify the links between these records. All three events pass the integrity check.

## 2:17 - 2:30 | Close

**Show** Return to Live Monitoring. Frame both rows and hold for three seconds after the last line.

> That is AgentShield. The agent proposes an action. The gateway decides whether it can run. And the operator can see the decision, the reason, and the evidence.

## If something goes wrong

- If Evaluate Policy does nothing, show Loaded Rules and skip the simulator lines. The simulator is a dry run. The terminal drives the actual requests.
- If Inspect does nothing, use the terminal's Matched rules line. If verification does nothing, open the current Verification URL printed in the terminal. It returns the backend result directly.
- An empty execution trace is expected for these direct gateway calls. Use the audit log and chain result. The separate agent workflow is outside this recording.
- If you accidentally stop the server, restart and repeat both requests. Each launch creates a new session ID.
- Keep the presentation focused on the two requests. The fixture also contains an unrelated quarantine sample. The approval service, Gemini, and the multi-container deployment are outside this demo.
- After recording, return to the final terminal prompt and press Enter. Close the local tabs.
