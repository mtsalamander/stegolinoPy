"""LDAP server probe (TCP/389).
Last updated: 2026-12-25 19:44

What it is for:
    Tells whether a host runs an LDAP directory server and how it treats
    anonymous clients: BER-encodes a BindRequest (version 3, empty name,
    simple authentication with empty credentials — an anonymous bind) and
    decodes the BindResponse result code (success, invalid credentials,
    insufficient access rights, ...). Reads nothing, writes nothing.

Flow:
    1. Target has no port -> nothing to do (LDAP is TCP/389, probe ports).
    2. Connect and send the BER-encoded LDAPMessage (SEQUENCE of messageID
       and the [APPLICATION 0] BindRequest).
    3. Parse the response as BER TLVs: SEQUENCE -> messageID INTEGER,
       BindResponse [APPLICATION 1] -> resultCode ENUMERATED, matchedDN,
       diagnosticMessage.
    4. Emit one Finding with the result code and its meaning. A closed
       port, timeout, or a non-LDAP reply emits nothing.
"""
# ------------------------------------------------------------------------------
# Author         : mtsalamander
# Project        : stegolinopy
# Repository     : https://github.com/mtsalamander/stegolinopy
# ------------------------------------------------------------------------------

from __future__ import annotations

import asyncio
import logging

from stegolinopy.core.models import Finding, ScanContext, Target
from stegolinopy.core.module import ScanModule
from stegolinopy.i18n import tr

logger = logging.getLogger(__name__)

#: Upper bound on the BindResponse we buffer from an untrusted peer. Real
#: responses are far below this; the cap bounds hostile servers.
_MAX_RESPONSE_BYTES = 1024 * 1024

#: LDAP result codes worth naming (RFC 4511 + the ones seen in the wild);
#: anything else is reported as a bare number.
_RESULT_CODES: dict[int, str] = {
    0: "success",
    1: "operations error",
    2: "protocol error",
    7: "authentication method not supported",
    8: "stronger authentication required",
    9: "confidentiality required",
    10: "SASL bind in progress",
    32: "no such object",
    48: "inappropriate authentication",
    49: "invalid credentials",
    50: "insufficient access rights",
    51: "busy",
    52: "unavailable",
    53: "referral",
}


def _encode_length(length: int) -> bytes:
    """BER length octets: short form below 0x80, long form above."""
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag: int, value: bytes) -> bytes:
    """One BER Tag-Length-Value element."""
    return bytes([tag]) + _encode_length(len(value)) + value


def build_anonymous_bind(message_id: int = 0) -> bytes:
    """BER-encoded LDAPMessage carrying an anonymous BindRequest (version 3)."""
    version = _tlv(0x02, b"\x03")  # INTEGER 3 (LDAP v3)
    name = _tlv(0x04, b"")  # empty LDAPDN -> anonymous
    auth = _tlv(0x80, b"")  # [0] simple, empty credentials
    bind_request = _tlv(0x60, version + name + auth)  # [APPLICATION 0]
    message_id_tlv = _tlv(0x02, message_id.to_bytes(max(1, (message_id.bit_length() + 7) // 8), "big"))
    return _tlv(0x30, message_id_tlv + bind_request)  # SEQUENCE (LDAPMessage)


def _parse_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Parse one BER TLV at `offset`; returns (tag, value, next offset)."""
    if offset >= len(data):
        raise ValueError("truncated TLV")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("bad length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        length = first
    end = offset + length
    if end > len(data):
        raise ValueError("truncated value")
    return tag, data[offset:end], end


def parse_bind_response(data: bytes) -> dict[str, object] | None:
    """Decode an LDAPMessage BindResponse; None when it is not LDAP."""
    try:
        tag, body, _ = _parse_tlv(data, 0)
        if tag != 0x30:
            return None
        tag_mid, _, next_off = _parse_tlv(body, 0)
        tag_resp, resp_body, _ = _parse_tlv(body, next_off)
        if tag_mid != 0x02 or tag_resp != 0x61:
            return None
        # BindResponse: resultCode ENUMERATED, matchedDN, diagnosticMessage.
        tag_code, code_value, next_off = _parse_tlv(resp_body, 0)
        if tag_code != 0x0A:
            return None
        result: dict[str, object] = {
            "result_code": int.from_bytes(code_value, "big") if code_value else 0
        }
        try:
            tag_dn, dn_value, next_off = _parse_tlv(resp_body, next_off)
            if tag_dn == 0x04:
                result["matched_dn"] = dn_value.decode("utf-8", errors="replace")
                tag_msg, msg_value, _ = _parse_tlv(resp_body, next_off)
                if tag_msg == 0x04:
                    result["diagnostic_message"] = msg_value.decode("utf-8", errors="replace")
        except ValueError:
            pass  # matchedDN/diagnosticMessage are optional
        return result
    except ValueError:
        return None


class LdapProbeModule(ScanModule):
    """Anonymous bind against an LDAP directory server."""

    name = "ldapprobe"

    async def run(self, target: Target, ctx: ScanContext) -> list[Finding]:
        if target.port is None:
            return []

        response = b""
        parsed: dict[str, object] | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(target.host, target.port),
                timeout=ctx.timeout,
            )
            try:
                writer.write(build_anonymous_bind())
                await writer.drain()
                # The BindResponse is one BER SEQUENCE: read its header, then
                # exactly the declared length — bounded, and never partial.
                tag = await asyncio.wait_for(reader.readexactly(1), timeout=ctx.timeout)
                if tag != b"\x30":
                    return []
                first_len = await asyncio.wait_for(reader.readexactly(1), timeout=ctx.timeout)
                first = first_len[0]
                if first & 0x80:
                    count = first & 0x7F
                    if count == 0 or count > 4:
                        return []
                    len_bytes = await asyncio.wait_for(
                        reader.readexactly(count), timeout=ctx.timeout
                    )
                    length = int.from_bytes(len_bytes, "big")
                    header = tag + first_len + len_bytes
                else:
                    length = first
                    header = tag + first_len
                if length > _MAX_RESPONSE_BYTES:
                    return []
                body = (
                    await asyncio.wait_for(reader.readexactly(length), timeout=ctx.timeout)
                    if length
                    else b""
                )
                response = header + body
                parsed = parse_bind_response(response)
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    logger.debug("ldapprobe writer close failed", exc_info=True)
        except Exception:
            logger.debug("ldapprobe module failed on %s", target, exc_info=True)

        if parsed is None:
            return []

        raw_code = parsed.get("result_code", 0)
        code = raw_code if isinstance(raw_code, int) else 0
        name = _RESULT_CODES.get(code, f"code {code}")
        logger.info("ldapprobe: %s -> result code %d (%s)", target, code, name)
        data = dict(parsed)
        data["result_name"] = name
        return [
            Finding(
                module=self.name,
                target=target,
                severity="info",
                summary=tr("summary.ldapprobe", code=code, name=name),
                data=data,
                capture=response or None,
            )
        ]
