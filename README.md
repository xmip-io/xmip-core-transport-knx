# xmip-core-transport-knx

KNX transport: KNXnet/IP tunnelling over the User Datagram Protocol (UDP), how a computer joins a building's KNX bus. One Stream is one group value write, a common External Message Interface (cEMI) `L_Data` frame to a group address; a longer Stream travels as a sequence of extended frames to the same group, flagged first and last, and arrives whole. A Send Location writes to a group through the interface its address names; a Receive Location is the interface's end of a tunnel, bound at its address, taking what a client writes. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

A Receive Location keeps its socket, bound as its transport is opened (`Configured::listening`, `transport::kept::Kept`): a datagram that arrives between two receives waits in its buffer for the next. An arrival's origin names the client and the group, `knx://127.0.0.1:49152/1/2/3`, and the client's address is the peer the identity gates read.

Each send opens a tunnelling connection to the interface, writes its telegrams, each acknowledged in sequence and repeated once where no acknowledgement comes, and disconnects. A send target may name another interface and group, `knx://host:3671/1/2/3`, read by `net::Target` in [xmip-core-library-net](https://github.com/xmip-io/xmip-core-library-net); a target that names none writes the Location's `group`.

## Acknowledgement

The client is acknowledged after the whole receive cycle. A Receive Location
is the interface's end of the tunnel and keeps it open between receives: the
telegrams of a Stream are acknowledged as they come, but the one that ends
it, flagged last, is acknowledged by the verdict: status `OK` on Accepted,
`E_DATA_CONNECTION` (0x26, KNX Standard 3.8.2, KNXnet/IP Core) on Failed,
which fails the client's write as retryable so it sends the Stream again.
KNXnet/IP has no status that refuses a telegram for good: every error status a
tunnelling acknowledgement carries concerns the connection, and a client
repeats or reconnects on it. So on Refused the telegram is acknowledged `OK`:
the Stream is taken and not sent again, and the refusal is what the runtime
audited. A client's disconnect is answered by
the receive that follows; a Send Location does not fail a write whose
disconnect goes unanswered, since every telegram was acknowledged. Each Stream
arrives whole.

## Security

- **The wire.** In the clear, both sides: plain KNXnet/IP over UDP.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** KNX IP Secure, which protects the tunnel, and KNX Data Secure, which protects each telegram (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `knx`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration).

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `local` | send | 0.0.0.0:0 | where a send binds to reach the interface |
| `group` | send | optional | the group written, main/middle/sub, when the target names none |
| `timeout` | both | 1 s | the wait on an acknowledgement or a connecting client |

A Send Location that leaves `group` out and sends to no group writes to `1/2/3`, the code's own default, which the declaration does not state (open problem 313). The declaration also holds `ANY_LOCAL` and `DEFAULT_TIMEOUT`, the code reading them from there.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
