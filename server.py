                            q.put_nowait(frame)
                        except queue.Full:
                            pass
    finally:
        with lock:
            if room.get(me) is outgoing:
                del room[me]
            if not room and calls.get(chat_id) is room:
                calls.pop(chat_id, None)


def websocket_handler(conn):
    try:
        for raw in conn:
            request = {}
            try:
                request = json.loads(raw)
                if not isinstance(request, dict):
                    raise ValueError("Invalid request")
                if request.get("op") == "call":
                    call_link(conn, request)
                    return
                reply = handle(request)
            except Refused as exc:
                reply = {"error": str(exc)}
            except (ValueError, TypeError, KeyError, AttributeError):
                reply = {"error": "Invalid request."}
            except Exception as exc:
                print("Request failed:", type(exc).__name__, flush=True)
                reply = {"error": "Server error. Try again."}
            reply["op"] = request.get("op") if isinstance(request, dict) else None
            conn.send(json.dumps(reply))
    except ConnectionClosed:
        pass


def http_health_check(connection, request):
    if request.headers.get("Upgrade", "").lower() == "websocket":
        return None
    if request.path.split("?")[0] in ("/", "/health"):
        return connection.respond(HTTPStatus.OK, "AVG Chat server is running.\n")
    return connection.respond(HTTPStatus.NOT_FOUND, "Not found.\n")


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "7878"))
    threading.Thread(target=backup_loop, daemon=True).start()
    with serve(websocket_handler, "0.0.0.0", port, max_size=8_000_000, process_request=http_health_check) as server:
        print(f"AVG Chat v2.7 WebSocket server listening on {port}", flush=True)
        server.serve_forever()
