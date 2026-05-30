#!/usr/bin/env python3
"""
Nessus-Backup: exportiert alle Scans (inkl. aller History-Laeufe) als .nessus
und baut die Nessus-Ordnerstruktur lokal nach.

Robust:
  - Retries NUR bei echten transienten Fehlern (Netzwerk/Timeout/502/503/504)
  - {"status":"error"} vom Server = PERMANENTER Export-Fehler -> kein Retry
  - Fallback: schlaegt ein History-Export permanent fehl, wird automatisch der
    AKTUELLE Scan-Stand (ohne history_id) gesichert, damit der Scan im Backup
    landet statt nur in Quarantaene
  - State nach JEDEM Scan gespeichert (Fortschritt ueberlebt Abbruch)
  - Quarantaene anhand eindeutiger history_id; eindeutige Dateinamen
  - Resume ueber vorhandene Dateien, atomares Schreiben

Inkrementell:
  - State-Datei merkt sich letzten Lauf + last_modification_date je Scan

TODO: bei manchen scheduled scans schlägt das backup noch fehl. wenn dort viele Einträge existieren. Hier müsste nochmal genauer schauen, woran das liegt.
"""

import requests, time, os, json, urllib3
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ----------------------------------------------------------------------------
# Konfiguration
# ----------------------------------------------------------------------------
BASE   = "https://10.x.x.x:8834"          # <-- IP des Scanners anpassen
ACCESS = os.environ["NESSUS_ACCESS_KEY"]
SECRET = os.environ["NESSUS_SECRET_KEY"]
OUTDIR = r"C:\Nessus_Backup"               # <-- Windows-Zielpfad

EXPORT_HISTORY  = True
DELAY_SECONDS   = 1.5
REQUEST_TIMEOUT = 60

MAX_RETRIES     = 5
RETRY_BACKOFF   = 5
TRANSIENT_CODES = {502, 503, 504}   # 500 NICHT mehr pauschal transient!
EXPORT_TIMEOUT  = 600

EXPORT_ATTEMPTS = 4
FALLBACK_TO_LATEST = True   # bei kaputtem History-Lauf aktuellen Stand sichern
STATE_FILE      = os.path.join(OUTDIR, ".backup_state.json")
USE_INCREMENTAL = True
# ----------------------------------------------------------------------------

HEADERS = {"X-ApiKeys": f"accessKey={ACCESS}; secretKey={SECRET}"}


class TransientError(Exception):
    """Voruebergehend - kompletten Export neu anstossen."""


class PermanentExportError(Exception):
    """Server meldet endgueltig 'error' fuer diesen Export - kein Retry."""


def api(method, path, allow_500_body=False, **kw):
    """Einzel-Request mit Retry bei echten transienten Fehlern.
    allow_500_body=True: bei HTTP 500 die Antwort trotzdem zurueckgeben,
    damit der Aufrufer den Body ({"status":"error"}) auswerten kann."""
    kw.setdefault("timeout", REQUEST_TIMEOUT)
    last_err = None
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            r = requests.request(method, BASE + path, headers=HEADERS,
                                  verify=False, **kw)
            if r.status_code == 500 and allow_500_body:
                return r  # Body-Auswertung beim Aufrufer
            if r.status_code in TRANSIENT_CODES:
                raise requests.exceptions.HTTPError(
                    f"{r.status_code} (transient)", response=r)
            if r.status_code == 404:
                raise TransientError(f"404 {path}")
            r.raise_for_status()
            return r
        except (requests.exceptions.HTTPError,
                requests.exceptions.ConnectionError,
                requests.exceptions.Timeout) as e:
            resp = getattr(e, "response", None)
            code = resp.status_code if resp is not None else None
            if code is not None and code not in TRANSIENT_CODES and code != 500:
                raise
            last_err = e
            if attempt < MAX_RETRIES:
                wait = RETRY_BACKOFF * attempt
                print(f"      (Versuch {attempt}/{MAX_RETRIES} fehlgeschlagen: "
                      f"{e} - erneut in {wait}s)")
                time.sleep(wait)
    raise TransientError(str(last_err))


def safe(name):
    name = "".join(c if c.isalnum() or c in "-_. " else "_" for c in name).strip()
    return name or "unnamed"


def load_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            st = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        st = {}
    st.setdefault("last_run", 0)
    st.setdefault("scan_last_mod", {})
    st["quarantine"] = set(st.get("quarantine", []))
    return st


def save_state(state):
    out = dict(state)
    out["quarantine"] = sorted(state["quarantine"])
    tmp = STATE_FILE + ".part"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    os.replace(tmp, STATE_FILE)


def get_folder_map():
    folders = api("GET", "/folders").json().get("folders") or []
    return {f["id"]: f["name"] for f in folders}


def _check_status(scan_id, fid):
    """Status abfragen; HTTP 500 + {'status':'error'} sauber als
    PermanentExportError erkennen."""
    r = api("GET", f"/scans/{scan_id}/export/{fid}/status", allow_500_body=True)
    try:
        status = r.json().get("status")
    except ValueError:
        status = None
    if r.status_code == 500:
        # typisch: {"status":"error"} -> Export serverseitig gescheitert
        raise PermanentExportError(f"server status 500 / {r.text[:120]}")
    return status


def _one_export_attempt(scan_id, body):
    fid = api("POST", f"/scans/{scan_id}/export", json=body).json()["file"]
    waited = 0
    while waited < EXPORT_TIMEOUT:
        status = _check_status(scan_id, fid)
        if status == "ready":
            break
        if status == "error":
            raise PermanentExportError("status 'error'")
        time.sleep(2)
        waited += 2
    else:
        raise TransientError("timeout beim warten auf 'ready'")
    return api("GET", f"/scans/{scan_id}/export/{fid}/download").content


def _download_to(path, data):
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def export_run(scan_id, scan_name, target_dir, history_id=None, label="",
               quarantine=None):
    """Rueckgabe: 'ok' | 'fail' | 'quarantined'."""
    if history_id is not None:
        qkey = f"{scan_id}:{history_id}"
        fname = f"{safe(scan_name)}_{scan_id}_{label}_h{history_id}.nessus"
    else:
        qkey = f"{scan_id}:latest"
        fname = f"{safe(scan_name)}_{scan_id}.nessus"
    path = os.path.join(target_dir, fname)

    if quarantine is not None and qkey in quarantine:
        print(f"    # in Quarantaene, uebersprungen: {fname}")
        return "quarantined"

    if os.path.exists(path) and os.path.getsize(path) > 0:
        print(f"    = uebersprungen (schon vorhanden): {fname}")
        return "ok"

    body = {"format": "nessus"}
    if history_id is not None:
        body["history_id"] = history_id

    for attempt in range(1, EXPORT_ATTEMPTS + 1):
        try:
            data = _one_export_attempt(scan_id, body)
            _download_to(path, data)
            print(f"    -> {fname} ({len(data):,} bytes)")
            time.sleep(DELAY_SECONDS)
            return "ok"

        except PermanentExportError as e:
            # KEIN Retry - der Server wird diesen Export nicht liefern
            print(f"    ! Export serverseitig nicht moeglich bei "
                  f"'{scan_name}' {label}: {e}")

            # Fallback: aktuellen Stand sichern, wenn ein History-Lauf kaputt ist
            if history_id is not None and FALLBACK_TO_LATEST:
                latest_name = f"{safe(scan_name)}_{scan_id}.nessus"
                latest_path = os.path.join(target_dir, latest_name)
                if os.path.exists(latest_path) and os.path.getsize(latest_path) > 0:
                    print(f"      -> aktueller Stand bereits gesichert "
                          f"({latest_name})")
                else:
                    print(f"      -> Fallback: sichere aktuellen Scan-Stand "
                          f"(ohne history_id)")
                    try:
                        data = _one_export_attempt(scan_id, {"format": "nessus"})
                        _download_to(latest_path, data)
                        print(f"      -> {latest_name} ({len(data):,} bytes)")
                        time.sleep(DELAY_SECONDS)
                    except Exception as e2:
                        print(f"      ! auch Fallback fehlgeschlagen: {e2}")

            if quarantine is not None:
                quarantine.add(qkey)
                print(f"      -> Quarantaene: {qkey} (kuenftig uebersprungen)")
            return "quarantined"

        except TransientError as e:
            if attempt < EXPORT_ATTEMPTS:
                wait = RETRY_BACKOFF * attempt
                print(f"    ~ Export-Versuch {attempt}/{EXPORT_ATTEMPTS} fuer "
                      f"'{scan_name}' {label} abgebrochen ({e}); "
                      f"neuer Anstoss in {wait}s")
                time.sleep(wait)
            else:
                print(f"    ! Export endgueltig fehlgeschlagen (transient) bei "
                      f"'{scan_name}' {label}: {e}")
                return "fail"

        except Exception as e:
            print(f"    ! Unerwarteter Fehler bei '{scan_name}' {label}: {e}")
            return "fail"


def backup_scan(s, folder_map, quarantine):
    sid, sname = s["id"], s["name"]
    folder_name = folder_map.get(s.get("folder_id"), "Unsortiert")
    target_dir = os.path.join(OUTDIR, safe(folder_name))
    os.makedirs(target_dir, exist_ok=True)

    print(f"[{sid}] {sname}   (Ordner: {folder_name})")

    results = []
    if EXPORT_HISTORY:
        try:
            detail = api("GET", f"/scans/{sid}").json()
        except Exception as e:
            print(f"    ! Konnte Details nicht laden: {e} - Scan uebersprungen")
            return False
        history = detail.get("history") or []
        if not history:
            results.append(export_run(sid, sname, target_dir,
                                      quarantine=quarantine))
        for h in history:
            hid = h["history_id"]
            ts = datetime.fromtimestamp(h["creation_date"]).strftime("%Y%m%d-%H%M%S")
            results.append(export_run(sid, sname, target_dir,
                                      history_id=hid, label=ts,
                                      quarantine=quarantine))
    else:
        results.append(export_run(sid, sname, target_dir, quarantine=quarantine))

    return "fail" not in results


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    state = load_state()
    last_run = state["last_run"]
    scan_last_mod = state["scan_last_mod"]
    quarantine = state["quarantine"]

    if USE_INCREMENTAL and last_run:
        print(f"Inkrementeller Lauf. Letztes Backup: "
              f"{datetime.fromtimestamp(last_run):%Y-%m-%d %H:%M:%S}")
    else:
        print("Voller Lauf (kein vorheriger Stand bzw. inkrementell deaktiviert).")
    if quarantine:
        print(f"{len(quarantine)} Lauf/Laeufe in Quarantaene (werden uebersprungen).")
    print()

    folder_map = get_folder_map()
    scans = api("GET", "/scans").json().get("scans") or []
    print(f"{len(scans)} Scans gesamt.\n")

    skipped_unchanged = 0
    failed = []

    for s in scans:
        sid = str(s["id"])
        lmod = s.get("last_modification_date") or 0

        if (USE_INCREMENTAL and last_run
                and sid in scan_last_mod
                and lmod <= scan_last_mod[sid]):
            skipped_unchanged += 1
            continue

        ok = backup_scan(s, folder_map, quarantine)
        if ok:
            scan_last_mod[sid] = lmod
        else:
            failed.append(f"[{sid}] {s['name']}")

        state["scan_last_mod"] = scan_last_mod
        state["quarantine"] = quarantine
        save_state(state)

    if skipped_unchanged:
        print(f"\n{skipped_unchanged} unveraenderte Scans uebersprungen.")
    if quarantine:
        print(f"\n{len(quarantine)} History-Lauf/Laeufe nicht per API exportierbar "
              f"(Quarantaene, aktueller Stand wurde wo moeglich gesichert):")
        for q in sorted(quarantine):
            print(f"   - {q}")
    if failed:
        print(f"\n{len(failed)} Scan(s) mit transienten Fehlern (naechster Lauf erneut):")
        for f in failed:
            print(f"   - {f}")

    state["last_run"] = int(time.time())
    save_state(state)
    print("\nFertig.")


if __name__ == "__main__":
    main()
