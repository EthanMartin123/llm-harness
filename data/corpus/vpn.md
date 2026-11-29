# VPN (Remote Access)

## Who needs the VPN
Faculty and staff must use the VPN to reach internal systems (file shares, HR and finance apps) from off campus. Students only need it for licensed library databases.

## Client and profile
Install the OpenVPN Connect client and import the profile named `CSUCI-Secure` from vpn.univ.test. The server is vpn.univ.test on UDP port 1194.

## Sign-in
Sign in with your university username and password, then approve the MFA prompt. MFA is mandatory for every VPN connection.

## Session limits
Idle VPN sessions disconnect after 30 minutes. Every session is ended after a maximum of 12 hours, after which you must reconnect.

## Troubleshooting
If the client shows "TLS handshake failed", re-download the `CSUCI-Secure` profile; profiles are reissued every January.
