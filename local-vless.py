#!/usr/bin/env python3
"""本机 VLESS WS 代理后端（无 socks 出站限制），监听 127.0.0.1:8080。"""
import asyncio, uuid, struct, socket

UUID = uuid.UUID('e62e7d33-e124-4884-9d4f-67be3b0de3ee').bytes



async def handle_ws(reader, writer):
    try:
        head = await reader.readuntil(b'\r\n\r\n')
        lines = head.decode('latin1').split('\r\n')
        if 'Upgrade: websocket' not in head.decode('latin1') and 'upgrade: websocket' not in head.decode('latin1'):
            writer.write(b'HTTP/1.1 400 Bad Request\r\n\r\n'); await writer.drain(); return
        import base64, hashlib
        key = ''
        for l in lines:
            if l.lower().startswith('sec-websocket-key:'): key = l.split(':',1)[1].strip()
        accept = base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        writer.write(f'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n'.encode())
        await writer.drain()
        buf = b''
        async def recv_msg():
            nonlocal buf
            while True:
                if len(buf) >= 2:
                    b1,b2 = buf[0],buf[1]
                    ln = b2 & 0x7f; off = 2
                    if ln == 126:
                        if len(buf) < 4: break
                        ln = struct.unpack('!H',buf[2:4])[0]; off = 4
                    elif ln == 127:
                        if len(buf) < 10: break
                        ln = struct.unpack('!Q',buf[2:10])[0]; off = 10
                    if b2 & 0x80:
                        if len(buf) < off+4: break
                        mask = buf[off:off+4]; off += 4
                    else: mask = None
                    if len(buf) < off+ln: break
                    payload = buf[off:off+ln]; buf = buf[off+ln:]
                    if mask: payload = bytes(payload[i]^mask[i%4] for i in range(ln))
                    return payload
                chunk = await reader.read(65536)
                if not chunk: return None
                buf += chunk
        def send_msg(payload):
            n = len(payload)
            if n < 126: hdr = bytes([0x81,n])
            elif n < 65536: hdr = bytes([0x81,126])+struct.pack('!H',n)
            else: hdr = bytes([0x81,127])+struct.pack('!Q',n)
            writer.write(hdr+payload)
        async def tcp_to_ws(r):
            try:
                while True:
                    d = await r.read(65536)
                    if not d: break
                    send_msg(d)
                    await writer.drain()
            except Exception: pass
        first = await recv_msg()
        if not first or len(first) < 20 or first[0] != 0 or first[1:17] != UUID:
            writer.close(); return
        al = first[17]; off = 18+al
        cmd = first[off]; port = struct.unpack('!H',first[off+1:off+3])[0]
        at = first[off+3]; p = off+4
        if at == 1: host = '.'.join(str(x) for x in first[p:p+4]); start = p+4
        elif at == 2:
            hl = first[p]; host = first[p+1:p+1+hl].decode(); start = p+1+hl
        elif at == 3:
            b = first[p:p+16]; host = ':'.join(f'{b[i]:02x}{b[i+1]:02x}' for i in range(0,16,2)); start = p+16
        else: writer.close(); return
        payload = first[start:]
        try:
            rr, ww = await asyncio.open_connection(host, port)
        except Exception as e:
            writer.close(); return
        send_msg(bytes([0, 0]))  # VLESS response header: ver=0, addon_len=0
        await writer.drain()
        if payload:
            ww.write(payload); await ww.drain()
        t1 = asyncio.create_task(tcp_to_ws(rr))
        async def ws_to_tcp():
            try:
                while True:
                    m = await recv_msg()
                    if m is None: break
                    ww.write(m); await ww.drain()
            except Exception: pass
            finally:
                try: ww.close()
                except Exception: pass
        t2 = asyncio.create_task(ws_to_tcp())
        await asyncio.wait([t1,t2], return_when=asyncio.FIRST_COMPLETED)
        t1.cancel(); t2.cancel()
    except Exception:
        pass
    finally:
        try: writer.close()
        except Exception: pass

async def main():
    srv = await asyncio.start_server(handle_ws, '127.0.0.1', 18082)
    print('LOCAL VLESS WS READY 127.0.0.1:8080', flush=True)
    async with srv: await srv.serve_forever()

asyncio.run(main())
