# Experiment 036: a header held until the server has been judged

Asked 2026-12-07. A computer comes by the account's NordLynx key by
presenting Nord's access token to Nord's API, and the API takes the
token in a header. The product's HTTP code (`crates/shared/http.rs`)
judges the server's certificate chain after the request line and the
headers have gone: enough for a path, too late for a token. A computer
or network that answers HTTPS in Nord's name under a root of its own
would have the token before the reply was refused.

Can Windows' HTTP client hold a header back until the chain has been
looked at? Microsoft's pages do not say (read 2026-12-07: the option
that gives the chain says "received during a negotiated SSL
connection" and no more; the page on the steps a program can be told
of says nothing of when the chain can be read).

Run on the development computer, 2026-12-07. In short: **yes.**

- Windows tells a program, if asked, when it is about to send a
  request. By then the connection is made and its TLS done.
- **The server's chain can be read at that step**, in HTTP/1.1 and in
  HTTP/2.
- **A header added at that step leaves with the request.**
- **A request closed at that step leaves nothing**: the listener was
  connected to and not one byte came.

So a secret can be kept out of the request until the chain has been
judged, added only if the judgment allows, and the request closed
otherwise. `http::get_holding` does that, since the same day.

## What was built

`harness/`: one program, `heldlab.exe`, on Microsoft's bindings and
nothing else. It asks Windows' HTTP client to tell it of every step of
a request and, at "sending the request", does one of three things:
nothing; adds a header; closes the request.

- **What leaves** is seen by a listener of its own on 127.0.0.1,
  without TLS: Windows' client would not, and should not, take a
  certificate of ours for a real name.
- **The steps over TLS** are seen against Nord's API: one request for
  the country list, as the tray makes, by address (no name is asked of
  anyone). There, at that step, it asks for the server's chain.

## Results

Whole output: `results/run-2026-12-07.txt`.

| | Nothing done | A header added | The request closed |
|---|---|---|---|
| To the listener: what arrived | the request, with the header given the ordinary way | the same, **and the added header** | **connected to; not one byte** |
| To the listener: the request | answered 200 | answered 200 | sending failed, error 12017 |
| To Nord's API, HTTP/1.1: the chain at that step | read, 3 certificates | read | read |
| To Nord's API, HTTP/1.1: the request | answered 200 | answered 200 | sending failed, error 12017 |
| To Nord's API, HTTP/2: the chain at that step | read, 3 certificates | read | read |
| To Nord's API, HTTP/2: the request | answered 200 | answered 200 | sending failed, error 12017 |

- The steps, in order, every time: looking the name up, name found,
  connecting, connected, **sending the request**, request sent, waiting
  for the reply, reply received. With the request closed at "sending
  the request", the next step told is the handle's closing: "request
  sent" never comes.
- The requests were made the plain way, each call waiting for its
  result; Windows told of the steps all the same, within the call.
- Error 12017 is `ERROR_WINHTTP_OPERATION_CANCELLED`.

## What this does not show

- **That the added header arrives in HTTP/2.** It was seen to arrive
  without TLS, in HTTP/1.1, and `get_holding` makes its request in
  HTTP/1.1. Over TLS it arrives too: `smuga key`, run by a person with
  a real access token on 2026-12-07, was given the key, which Nord's
  API does not give without the token. (With a made-up token Nord
  refused, as it should.) Safety does not lean on any of this: the
  header is not in the request at all until the judgment allows, so if
  Windows did not send it the exchange would fail, not leak.
- **That nothing leaves a closed request over TLS.** Seen without TLS.
  The same reasoning: what is held was never added.
- **A hostile server.** The product's refusal of one, with a token
  held, has not been watched from the server's side. Experiment 023's
  test machine (a server of ours under an authority of its own) is
  where that can be done.
- **A proxy.** Whether "sending the request" is told for the request to
  the proxy that opens the way, before the server's TLS, was not tried.
  If it is, the request is closed there and the exchange fails; nothing
  held is sent.
- **Other versions of Windows.**

## To run

    ./build.sh
    built/heldlab.exe

As an ordinary user. It changes nothing: it listens on 127.0.0.1 for
its own three requests and makes six to Nord's API.
