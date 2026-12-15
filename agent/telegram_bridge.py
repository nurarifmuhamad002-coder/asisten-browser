import asyncio
import base64
from collections import deque
import json
import os
from pathlib import Path
import re
import secrets
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Set

import httpx

from agent.llm_providers import get_shared_http
from agent.security import (
    PersistentSecurityState,
    StorageUnavailableError,
    redact_secrets,
    register_runtime_secret,
    resolve_storage_config,
)

if TYPE_CHECKING:
    from agent.orchestrator import AgentOrchestrator


MAIN_MENU_KB: Dict[str, Any] = {
    "keyboard": [
        [{"text": "📸 Cek Layar"}, {"text": "📂 Daftar File"}],
        [{"text": "🔒 Keamanan"}, {"text": "⏹️ Stop / Menu"}],
    ],
    "resize_keyboard": True,
    "is_persistent": True,
}

BOT_COMMANDS: List[Dict[str, str]] = [
    {"command": "menu", "description": "Tampilkan Menu Utama"},
    {"command": "ngobrol", "description": "Mode Ngobrol AI Cepat (tanpa browser)"},
    {"command": "tugas", "description": "Mode Kerjain Tugas Otomatis di Web"},
    {"command": "buka", "description": "Buka Website & Login Aman"},
    {"command": "layar", "description": "Kirim Foto Layar Browser Sekarang"},
    {"command": "status_tugas", "description": "Cek Status & Checkpoint Tugas Terakhir"},
    {"command": "lanjut", "description": "Lanjutkan Tugas dari Checkpoint Terakhir"},
    {"command": "persona", "description": "Atur Nama & Gaya Bahasa Bot"},
    {"command": "stats", "description": "Lihat Bukti Performa (RAM, CPU, Hemat Token)"},
    {"command": "search", "description": "Pilih Mesin Pencari di Chrome (Google/Bing/Yahoo)"},
    {"command": "model", "description": "Pilih Model AI (Pro/Flash/Lite/Auto)"},
    {"command": "kunci", "description": "Kunci Bot & Web Khusus HP Lu"},
    {"command": "stop", "description": "Hentikan Proses Saat Ini"},
]


class TelegramBotBridge:
    """
    Jembatan interaktif ke Telegram di HP user dengan Menu Tombol Langsung + Private Owner Lock:
    1. 💬 Ngobrol AI — Tanya jawab & bantuan tugas instan (<1 detik) tanpa buka browser
    2. 📝 Kerjain Tugas Web — AI mengoperasikan browser multi-langkah + buat file
    3. 🌐 Buka Web — Buka website apa saja + tombol layar live untuk login aman
    4. 🔒 Keamanan (Private Lock) — Kunci bot & layar web live khusus pemilik tunggal
    """

    def __init__(
        self,
        state_dir: Optional[str] = None,
        allow_writes: Optional[bool] = None,
        write_block_reason: str = "",
    ) -> None:
        self.token: str = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        register_runtime_secret(self.token)
        self.orchestrator: Optional["AgentOrchestrator"] = None

        if state_dir is None:
            st = resolve_storage_config()
            sec_dir = Path(st["profile_dir"])
            if allow_writes is None:
                allow_writes = bool(st["allow_writes"])
            if not write_block_reason:
                write_block_reason = st.get("error", "")
        else:
            sec_dir = Path(state_dir)
            if allow_writes is None:
                allow_writes = True

        self._sec_dir: str = str(sec_dir)
        self.allow_writes: bool = bool(allow_writes)
        self.write_block_reason: str = (
            write_block_reason
            or "Penulisan security_state diblokir karena penyimpanan persisten tidak tersedia."
        )
        self._sec_store = PersistentSecurityState(
            sec_dir,
            allow_writes=self.allow_writes,
            write_block_reason=self.write_block_reason,
        )
        saved_sec = self._sec_store.load()

        render_url = os.getenv("RENDER_EXTERNAL_URL", "").strip()
        railway_dom = os.getenv("RAILWAY_PUBLIC_DOMAIN", "").strip()
        space_host = os.getenv("SPACE_HOST", "").strip()

        auto_url = (
            render_url
            or (f"https://{railway_dom}" if railway_dom else "")
            or (f"https://{space_host}" if space_host else "")
        )
        self.public_web_url: str = (os.getenv("PUBLIC_WEB_URL", "").strip() or auto_url).rstrip("/")
        self.use_webhook: bool = bool(
            render_url or railway_dom or space_host or os.getenv("PUBLIC_WEB_URL", "").strip().startswith("https://")
        )

        # Private Owner Lock (Environment Variable > Persisted Disk State)
        raw_owner = os.getenv("TELEGRAM_OWNER_ID", "").strip()
        persisted_owner = saved_sec.get("owner_id")
        if raw_owner.isdigit():
            self.owner_id: Optional[int] = int(raw_owner)
        elif isinstance(persisted_owner, int) and persisted_owner > 0:
            self.owner_id = persisted_owner
        else:
            self.owner_id = None

        self.owner_label: str = saved_sec.get("owner_label") or (f"ID {self.owner_id}" if self.owner_id else "")
        self.web_access_key: str = (
            os.getenv("WEB_ACCESS_PIN", "").strip()
            or str(saved_sec.get("web_access_key") or "")
            or str(100000 + secrets.randbelow(900000))
        )
        self.webhook_secret: str = (
            os.getenv("TELEGRAM_WEBHOOK_SECRET", "").strip()
            or str(saved_sec.get("webhook_secret") or "")
            or PersistentSecurityState.generate_webhook_secret()
        )
        self._webhook_secret_registered: bool = False
        register_runtime_secret(self.web_access_key)
        register_runtime_secret(self.webhook_secret)
        if self.allow_writes:
            self._persist_security()

        self.active_chat_ids: Set[int] = {self.owner_id} if self.owner_id else set()
        self.chat_modes: Dict[int, str] = {}  # "chat" | "agent" | "open_web"
        self.last_output_text: Dict[int, str] = {}
        self._status_msg_ids: Dict[int, int] = {}
        self._status_card_seq: Dict[int, int] = {}
        self._last_rendered_card: Dict[int, str] = {}
        self._run_seq: int = 0
        self._active_run_seq: int = 0
        self._run_started_at: float = 0.0
        self._last_step_num: int = 0
        self._last_thought: str = ""
        self._heartbeat_task: Optional[asyncio.Task] = None
        self._seen_update_ids: Set[int] = set()
        self._seen_update_order: deque[int] = deque()
        self._max_seen_updates: int = 1000
        self._chat_locks: Dict[int, asyncio.Lock] = {}
        self._bg_tasks: Set[asyncio.Task] = set()
        self._answered_chat: Dict[int, int] = {}
        self._last_update_id: Dict[int, int] = {}
        self._lock_watchdog_task: Optional[asyncio.Task] = None
        self._poll_task: Optional[asyncio.Task] = None
        self._offset: int = 0
        self.bot_username: str = ""

    def _get_chat_lock(self, chat_id: int) -> asyncio.Lock:
        lk = self._chat_locks.get(chat_id)
        if lk is None:
            lk = asyncio.Lock()
            self._chat_locks[chat_id] = lk
        return lk

    def _mark_update_seen(self, uid: Optional[int]) -> bool:
        """Mengembalikan True jika update_id duplikat. Menggunakan antrean FIFO terbatas tanpa pernah menghapus seluruh set sekaligus."""
        if uid is None:
            return False
        if uid in self._seen_update_ids:
            return True
        while len(self._seen_update_order) >= self._max_seen_updates:
            oldest = self._seen_update_order.popleft()
            self._seen_update_ids.discard(oldest)
        self._seen_update_order.append(uid)
        self._seen_update_ids.add(uid)
        return False

    async def _retire_active_cards(self, header_label: str = "⏹️ STATUS: TERHENTI") -> None:
        """Menutup kartu progress aktif dan mencabut ikatan message_id agar task lama tidak menimpa kartu baru."""
        if self._active_run_seq > 0:
            await self._finalize_progress_cards(header_label, clear_after=True)
        self._run_seq += 1
        self._active_run_seq = 0
        self._status_msg_ids.clear()
        self._status_card_seq.clear()
        if self._heartbeat_task and not self._heartbeat_task.done():
            self._heartbeat_task.cancel()

    async def _begin_new_agent_card(
        self,
        chat_id: int,
        card_text: str,
        reply_markup: Optional[Dict[str, Any]] = None,
    ) -> int:
        """Menghentikan task lama lebih dulu, mengisolasi token run baru, lalu mendaftarkan kartu progress baru."""
        if self.orchestrator:
            await self.orchestrator.stop_goal(silent=True)
        await self._retire_active_cards("⏹️ TUGAS DIGANTIKAN PERINTAH BARU")
        self._run_seq += 1
        run_token = self._run_seq
        self._active_run_seq = run_token
        mid = await self.send_text(chat_id, card_text, reply_markup=reply_markup)
        if mid:
            self._status_msg_ids[chat_id] = mid
            self._status_card_seq[chat_id] = run_token
            self._last_rendered_card[chat_id] = card_text
        return run_token

    def _persist_security(self) -> None:
        if not self.allow_writes:
            raise StorageUnavailableError(self.write_block_reason)
        try:
            self._sec_store.save(
                owner_id=self.owner_id,
                owner_label=self.owner_label,
                web_access_key=self.web_access_key,
                webhook_secret=self.webhook_secret,
            )
        except StorageUnavailableError:
            raise
        except Exception:
            pass

    def verify_webhook_request(self, header_secret: Optional[str]) -> bool:
        """Memverifikasi header X-Telegram-Bot-Api-Secret-Token jika webhook sudah didaftarkan dengan secret_token."""
        if not self._webhook_secret_registered:
            return True
        return bool(header_secret and secrets.compare_digest(header_secret, self.webhook_secret))

    def attach_orchestrator(self, orchestrator: "AgentOrchestrator") -> None:
        self.orchestrator = orchestrator
        # Pasang notifikasi transparan: tiap kali bot mau riset web, dia MEMBUKA
        # mesin pencari di browser sungguhan. User harus lihat itu, bukan diam-diam.
        try:
            brain = getattr(orchestrator, "brain", None)
            if brain is not None:
                async def _notify_search(query: str, url: str) -> None:
                    cid = self.owner_id
                    if not cid:
                        return
                    await self.send_text(
                        cid,
                        f"🔎 Gua buka browser dulu buat nyari ini:\n"
                        f"   {query[:120]}\n\n"
                        f"🌐 {url[:180]}\n\n"
                        f"Tunggu bentar, gua baca hasilnya.",
                    )

                brain.search_notice_cb = _notify_search
        except Exception:
            pass

    @property
    def is_configured(self) -> bool:
        return bool(self.token)

    @property
    def is_locked(self) -> bool:
        return self.owner_id is not None

    def protected_web_url(self) -> str:
        if not self.public_web_url:
            return ""
        if self.is_locked:
            sep = "&" if "?" in self.public_web_url else "?"
            return f"{self.public_web_url}{sep}k={self.web_access_key}"
        return self.public_web_url

    def public_dict(self) -> Dict[str, Any]:
        return {
            "configured": self.is_configured,
            "bot_username": self.bot_username,
            "mode": "webhook" if self.use_webhook else "polling",
            "running": bool(self.use_webhook or (self._poll_task and not self._poll_task.done())),
            "masked_token": (self.token[:6] + "••••" + self.token[-4:]) if len(self.token) > 12 else "",
            "locked": self.is_locked,
            "owner_id": self.owner_id,
        }

    async def configure(self, token: str, public_web_url: str = "", owner_id: Optional[int] = None) -> Dict[str, Any]:
        await self.stop()
        clean = (token or "").strip()
        if public_web_url:
            self.public_web_url = public_web_url.strip().rstrip("/")
        if owner_id is not None and owner_id > 0:
            self.owner_id = owner_id
            self.active_chat_ids = {owner_id}
        if not clean:
            self.token = ""
            self.bot_username = ""
            return self.public_dict()

        client = get_shared_http()
        resp = await client.get(f"https://api.telegram.org/bot{clean}/getMe", timeout=12.0)
        data = resp.json()
        if not data.get("ok"):
            raise ValueError("Token Bot Telegram tidak valid. Pastikan copy langsung dari @BotFather.")
        self.bot_username = data["result"].get("username", "")

        self.token = clean
        register_runtime_secret(clean)
        try:
            await client.post(
                f"https://api.telegram.org/bot{clean}/setMyCommands",
                json={"commands": BOT_COMMANDS},
                timeout=10.0,
            )
        except Exception:
            pass

        if self.use_webhook and self.public_web_url.startswith("https://"):
            wh_url = self.public_web_url.rstrip("/") + "/api/telegram/webhook"
            wh_resp = await client.post(
                f"https://api.telegram.org/bot{clean}/setWebhook",
                json={
                    "url": wh_url,
                    "drop_pending_updates": False,
                    "secret_token": self.webhook_secret,
                },
                timeout=12.0,
            )
            if wh_resp.status_code == 200 and wh_resp.json().get("ok"):
                self._webhook_secret_registered = True
        else:
            self._webhook_secret_registered = False
            await client.post(f"https://api.telegram.org/bot{clean}/deleteWebhook", timeout=10.0)
            self._poll_task = asyncio.create_task(self._poll_loop())

        if self.allow_writes:
            self._persist_security()
        return self.public_dict()

    async def start_if_env_set(self) -> None:
        if self.token:
            try:
                await self.configure(self.token, self.public_web_url)
                if not self.allow_writes and self.owner_id:
                    await self.send_text(
                        self.owner_id,
                        f"❌ ERROR PENYIMPANAN PERSISTEN RAILWAY:\n{self.write_block_reason}\n\n"
                        "Penulisan data penting ke filesystem sementara diblokir. Pastikan Railway Volume (/data) terpasang dan writable.",
                    )
            except Exception:
                pass

    async def stop(self) -> None:
        if self._poll_task and not self._poll_task.done():
            self._poll_task.cancel()
            try:
                await self._poll_task
            except asyncio.CancelledError:
                pass
        self._poll_task = None

    async def process_webhook_update(self, upd: Dict[str, Any]) -> None:
        task = asyncio.create_task(self._handle_update(upd))
        # Simpan referensi supaya tidak di-garbage-collect & exception-nya tidak hilang diam-diam
        self._bg_tasks.add(task)
        task.add_done_callback(self._log_bg_task_failure)

    def _log_bg_task_failure(self, task: "asyncio.Task[Any]") -> None:
        self._bg_tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            print(f"[telegram] UNCAUGHT task error: {type(exc).__name__}: {exc}", flush=True)

    async def _poll_loop(self) -> None:
        base_url = f"https://api.telegram.org/bot{self.token}"
        async with httpx.AsyncClient(timeout=35.0) as client:
            while self.token:
                try:
                    resp = await client.get(
                        f"{base_url}/getUpdates",
                        params={"offset": self._offset, "timeout": 25},
                    )
                    data = resp.json()
                    if not data.get("ok"):
                        await asyncio.sleep(3)
                        continue
                    for upd in data.get("result", []):
                        self._offset = max(self._offset, upd["update_id"] + 1)
                        # Isolasi per-update: satu pesan bermasalah TIDAK boleh membunuh listener.
                        try:
                            await self._handle_update(upd)
                        except Exception as exc:
                            print(f"[telegram] update {upd.get('update_id')} gagal: {type(exc).__name__}: {exc}", flush=True)
                            cid_u = (upd.get("message") or {}).get("chat", {}).get("id")
                            if cid_u:
                                try:
                                    await self.send_text(
                                        cid_u,
                                        f"⚠️ Ada error saat proses pesan itu ({type(exc).__name__}). Ketik ulang ya bro.",
                                        reply_markup=MAIN_MENU_KB,
                                    )
                                except Exception:
                                    pass
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    print(f"[telegram] poll loop error: {type(exc).__name__}: {exc}", flush=True)
                    await asyncio.sleep(3)

    def _live_browser_inline_kb(self, include_task_btn: bool = True) -> Dict[str, Any]:
        rows: List[List[Dict[str, Any]]] = []
        live_u = self.protected_web_url()
        if live_u.startswith("https://"):
            rows.append([{"text": "🖥️ Buka & Kontrol Layar Live", "url": live_u}])
        action_row: List[Dict[str, Any]] = [{"text": "🔄 Foto Ulang Layar", "callback_data": "snap_screen"}]
        if include_task_btn:
            action_row.insert(0, {"text": "📝 Kerjain di Web Ini", "callback_data": "mode_agent"})
        rows.append(action_row)
        return {"inline_keyboard": rows}

    def _lock_owner(self, user_id: int, user_obj: Dict[str, Any]) -> None:
        uname = user_obj.get("username")
        fname = user_obj.get("first_name") or "Pemilik"
        self.owner_id = user_id
        self.owner_label = f"{fname} (@{uname})" if uname else f"{fname} (ID: {user_id})"
        # Bersihkan chat_id lain agar notifikasi hanya masuk ke pemilik tunggal
        self.active_chat_ids = {user_id}
        self._persist_security()

    async def _send_security_panel(self, chat_id: int, user_id: int) -> None:
        if self.is_locked:
            live_u = self.protected_web_url()
            kb: Dict[str, Any] = {
                "inline_keyboard": [
                    [{"text": "🔄 Ganti PIN Akses Web Baru", "callback_data": "regen_pin"}],
                    [{"text": "🔓 Buka Kunci Sementara", "callback_data": "unlock_owner"}],
                ]
            }
            if live_u.startswith("https://"):
                kb["inline_keyboard"].insert(0, [{"text": "🖥️ Buka Layar Live (Khusus Pemilik)", "url": live_u}])

            await self.send_text(
                chat_id,
                "🔒 STATUS KEAMANAN: TERKUNCI RAPAT\n\n"
                f"• Pemilik Tunggal: {self.owner_label or self.owner_id}\n"
                f"• Telegram ID Lu: {self.owner_id}\n"
                f"• PIN Web Cadangan: {self.web_access_key}\n\n"
                "Perlindungan aktif:\n"
                "1. Orang lain yang chat bot Telegram ini langsung ditolak otomatis.\n"
                "2. Link web layar browser juga dikunci — orang luar gak bisa ngintip layar lu.\n\n"
                f"💡 Biar permanen selamanya walau server restart, simpan juga di Variables Railway:\n"
                f"TELEGRAM_OWNER_ID = {self.owner_id}",
                reply_markup=kb,
            )
        else:
            kb = {
                "inline_keyboard": [
                    [{"text": "🔒 Kunci Bot & Layar Khusus HP Gua Sekarang", "callback_data": "lock_owner"}]
                ]
            }
            await self.send_text(
                chat_id,
                "⚠️ STATUS KEAMANAN: BELUM DIKUNCI\n\n"
                f"Telegram ID lu terdeteksi: {user_id}\n"
                "Tap tombol di bawah ini buat ngunci bot & layar browser biar cuma HP lu satu-satunya yang bisa ngakses:",
                reply_markup=kb,
            )

    async def _send_main_menu(self, chat_id: int, prefix: str = "") -> None:
        sec_status = f"🔒 Terkunci Khusus HP Lu (ID: {self.owner_id})" if self.is_locked else "⚠️ Belum Dikunci (Tap '🔒 Keamanan')"
        body = (
            f"{prefix}"
            "🤖 Asisten Pintar Otomatis Aktif!\n"
            f"• Keamanan: {sec_status}\n\n"
            "Sekarang lu NGGAK PERLU pencet mode apa-apa dulu — langsung ketik aja bebas di chat:\n"
            "• Mau ngobrol / tanya soal / cek saham & BTC ➔ langsung dijawab kilat!\n"
            "• Mau nyuruh buka web, login, isi form, belanja, atau riset jadi Word/Excel/PDF ➔ robot browser langsung jalan otomatis!\n\n"
            "Tombol bantu cepat di bawah:\n"
            "• 📸 Cek Layar — Intip foto layar browser sekarang\n"
            "• 📂 Daftar File — Ambil / hapus file hasil kerjaan\n"
            "• 🔒 Keamanan — Kunci bot khusus HP lu\n"
            "• ⏹️ Stop / Menu — Hentikan proses kapan aja"
        )
        await self.send_text(chat_id, body, reply_markup=MAIN_MENU_KB)

    async def _handle_update(self, upd: Dict[str, Any]) -> None:
        if not self.orchestrator:
            return

        uid = upd.get("update_id")
        if self._mark_update_seen(uid):
            return

        # WATCHDOG ANTI-BISU: catat bahwa pesan ini WAJIB dibalas dalam 20 detik.
        # Kalau ternyata tidak ada balasan sama sekali, watchdog akan melapor ke user.
        _wm = upd.get("message") or upd.get("edited_message") or {}
        _w_chat = (_wm.get("chat") or {}).get("id")
        if _w_chat and ("message" in upd or "edited_message" in upd):
            self._last_update_id[int(_w_chat)] = int(uid or 0)
            asyncio.create_task(self._silence_watchdog(int(_w_chat), uid, _wm))

        # -------------------- INLINE BUTTON CALLBACKS --------------------
        if "callback_query" in upd:
            cb = upd["callback_query"]
            cb_id = cb.get("id")
            data = cb.get("data", "")
            from_user = cb.get("from") or {}
            sender_id = from_user.get("id")
            chat_id = cb.get("message", {}).get("chat", {}).get("id")
            if not chat_id or not sender_id:
                return

            # PRIVATE LOCK GUARD
            if not self.allow_writes:
                if self.owner_id is not None and sender_id == self.owner_id:
                    await self._answer_cb(cb_id, "❌ Penyimpanan persisten bermasalah.")
                    await self.send_text(
                        chat_id,
                        f"❌ ERROR KONFIGURASI PENYIMPANAN PERSISTEN:\n{self.write_block_reason}\n\n"
                        "Penulisan state penting ke lokasi sementara diblokir.",
                    )
                else:
                    await self._answer_cb(cb_id, "🚫 Sistem dikunci karena penyimpanan persisten tidak tersedia.")
                return

            if self.is_locked and sender_id != self.owner_id:
                await self._answer_cb(cb_id, "🚫 Akses Ditolak! Bot ini dikunci pemiliknya.")
                return

            if data == "lock_owner":
                self._lock_owner(sender_id, from_user)
                await self._answer_cb(cb_id, "🔒 Berhasil dikunci khusus ke HP lu!")
                await self._send_security_panel(chat_id, sender_id)
                return

            if data == "unlock_owner":
                self.owner_id = None
                self.owner_label = ""
                self._persist_security()
                await self._answer_cb(cb_id, "🔓 Kunci dibuka sementara.")
                await self._send_security_panel(chat_id, sender_id)
                return

            if data == "regen_pin":
                self.web_access_key = str(100000 + secrets.randbelow(900000))
                register_runtime_secret(self.web_access_key)
                self._persist_security()
                await self._answer_cb(cb_id, f"PIN baru dibuat: {self.web_access_key}")
                await self._send_security_panel(chat_id, sender_id)
                return

            self.active_chat_ids.add(chat_id)

            if data == "approve":
                await self.orchestrator.resolve_approval("approve")
                await self._answer_cb(cb_id, "Disetujui! Melanjutkan...")
            elif data == "reject":
                await self.orchestrator.resolve_approval("reject")
                await self._answer_cb(cb_id, "Dibatalkan.")
            elif data == "resume_login":
                await self.orchestrator.resume_from_takeover()
                self.start_progress_heartbeat()
                await self._answer_cb(cb_id, "Melanjutkan pekerjaan...")
            elif data == "stop_running":
                await self._retire_active_cards("⏹️ STATUS: TERHENTI (Dihentikan pengguna)")
                await self.orchestrator.stop_goal(silent=False)
                await self._answer_cb(cb_id, "Pekerjaan dihentikan.")
            elif data == "clear_user_mem":
                self.orchestrator.clear_user_memories()
                await self._answer_cb(cb_id, "🗑️ Memori dikosongkan!")
                await self.send_text(chat_id, "🗑️ Semua memori profil sudah dikosongkan.", reply_markup=MAIN_MENU_KB)
            elif data == "snap_screen":
                await self._answer_cb(cb_id, "Mengambil foto layar...")
                await self._send_screen_snapshot(chat_id)
            elif data == "mode_agent":
                self.chat_modes[chat_id] = "agent"
                await self._answer_cb(cb_id, "Mode Kerjain Tugas Web aktif!")
                cur_u = self.orchestrator.browser.page.url if self.orchestrator.browser.page else ""
                await self.send_text(
                    chat_id,
                    f"📝 Sip bro! Sekarang tulis apa yang mau gua kerjain di web ini ({cur_u}):",
                    reply_markup=MAIN_MENU_KB,
                )
            elif data == "save_upload_md":
                async with self._get_chat_lock(chat_id):
                    last_note = self.orchestrator.persistent_notes.get("hasil_baca_terakhir", "")
                    if not last_note:
                        await self._answer_cb(cb_id, "Belum ada hasil baca foto/file.")
                        return
                    saved = self.orchestrator.file_manager.write_file("hasil_baca_telegram.md", last_note)
                    fpath = self.orchestrator.file_manager.get_file_path(saved["name"])
                    await self._answer_cb(cb_id, "Mengirim file...")
                    await self.send_document(chat_id, fpath.name, fpath.read_bytes(), "📄 Hasil baca berhasil disimpan!")
            elif data == "use_upload_web":
                self.chat_modes[chat_id] = "agent"
                await self._answer_cb(cb_id, "Siap dipakai di browser!")
                cur_u = self.orchestrator.browser.page.url if self.orchestrator.browser.page else ""
                await self.send_text(
                    chat_id,
                    f"📝 Data dari foto/file barusan udah gua pegang!\n"
                    f"Sekarang ketik mau diapain di browser (halaman aktif: {cur_u}), contoh:\n"
                    "• isikan data tadi ke formulir di layar ini\n"
                    "• buka [link web] lalu masukkan data tadi",
                    reply_markup=MAIN_MENU_KB,
                )
            elif data.startswith("exp:"):
                async with self._get_chat_lock(chat_id):
                    fmt = data.split(":", 1)[1].lower()
                    src_txt = self.last_output_text.get(chat_id) or self.orchestrator.persistent_notes.get("hasil_baca_terakhir", "")
                    if not src_txt:
                        await self._answer_cb(cb_id, "Belum ada isi teks untuk dijadikan file.")
                        return
                    await self._answer_cb(cb_id, f"Menyiapkan file .{fmt.upper()}...")
                    from datetime import datetime as _dt
                    saved = self.orchestrator.file_manager.export_formatted(f"dokumen_{_dt.now().strftime('%H%M%S')}", src_txt, fmt)
                    fpath = self.orchestrator.file_manager.get_file_path(saved["name"])
                    await self.send_document(chat_id, fpath.name, fpath.read_bytes(), f"📄 Siap kumpul: {fpath.name}")
            elif data.startswith("dl_file:"):
                fname = data.split(":", 1)[1]
                await self._answer_cb(cb_id, f"Mengirim {fname}...")
                try:
                    fpath = self.orchestrator.file_manager.get_file_path(fname)
                    await self.send_document(chat_id, fpath.name, fpath.read_bytes(), f"📄 File: {fpath.name}")
                except Exception as exc:
                    await self.send_text(chat_id, f"Gagal mengambil file: {exc}")
            elif data.startswith("rm_file:"):
                fname = data.split(":", 1)[1]
                await self._answer_cb(cb_id, "Konfirmasi penghapusan diperlukan")
                kb_confirm = {
                    "inline_keyboard": [
                        [
                            {"text": f"✅ Ya, Hapus '{fname[:24]}'", "callback_data": f"confirm_rm:{fname}"},
                            {"text": "❌ Batal", "callback_data": "cancel_rm"},
                        ]
                    ]
                }
                await self.send_text(
                    chat_id,
                    f"🛡️ Konfirmasi Penghapusan File:\nYakin ingin menghapus permanen file `{fname}` dari Workspace?",
                    reply_markup=kb_confirm,
                )
            elif data.startswith("confirm_rm:"):
                async with self._get_chat_lock(chat_id):
                    fname = data.split(":", 1)[1]
                    self.orchestrator.file_manager.delete_file(fname)
                    await self._answer_cb(cb_id, f"🗑️ {fname} dihapus!")
                    await self.send_text(chat_id, f"🗑️ File '{fname}' berhasil dihapus dari Workspace.", reply_markup=MAIN_MENU_KB)
            elif data == "cancel_rm":
                await self._answer_cb(cb_id, "Penghapusan dibatalkan.")
                await self.send_text(chat_id, "✅ Penghapusan file dibatalkan.", reply_markup=MAIN_MENU_KB)
            return

        # -------------------- PHOTO / DOCUMENT / TEXT MESSAGES --------------------
        msg = upd.get("message") or {}
        chat = msg.get("chat") or {}
        from_user = msg.get("from") or {}
        chat_id = chat.get("id")
        sender_id = from_user.get("id") or chat_id
        if not chat_id:
            return

        # PRIVATE LOCK GUARD — Tolak siapa pun selain pemilik tunggal!
        if not self.allow_writes:
            if self.owner_id is not None and sender_id == self.owner_id:
                await self.send_text(
                    chat_id,
                    f"❌ ERROR KONFIGURASI PENYIMPANAN PERSISTEN:\n{self.write_block_reason}\n\n"
                    "Penulisan data penting ke filesystem sementara diblokir.",
                )
            else:
                await self.send_text(
                    chat_id,
                    "🚫 Sistem dikunci sementara karena penyimpanan persisten tidak tersedia.",
                )
            return

        if self.is_locked and sender_id != self.owner_id:
            await self.send_text(
                chat_id,
                "🚫 Akses Ditolak.\nBot & Cloud Browser ini milik pribadi dan sudah dikunci oleh pemiliknya.",
            )
            return

        self.active_chat_ids.add(chat_id)

        # JALUR CEPAT (FAST-PATH TANPA ANTRE LOCK) UNTUK KONTROL DARURAT:
        # Stop, Cek Layar, Balasan Kredensial Takeover, & Tanya Kabar saat RUNNING tidak boleh terblokir request lain!
        if not ("photo" in msg or "document" in msg or "voice" in msg or "audio" in msg):
            fast_text = (msg.get("text") or "").strip()
            fast_low = fast_text.lower().strip()
            fast_mid = msg.get("message_id")
            if fast_text:
                if fast_text == "⏹️ Stop / Menu" or fast_low in ("/stop", "stop", "berhenti", "batal"):
                    await self._retire_active_cards("⏹️ STATUS: TERHENTI (Dihentikan pengguna)")
                    await self.orchestrator.stop_goal(silent=True)
                    self.chat_modes[chat_id] = "auto"
                    await self._send_main_menu(chat_id, "⏹️ Proses yang lagi jalan udah dihentikan.\n\n")
                    return

                if fast_text == "📸 Cek Layar" or fast_low in ("/layar", "/ss", "layar", "ss", "cek layar"):
                    await self._send_screen_snapshot(chat_id)
                    return

                if fast_low in ("/lanjut", "udah login", "sudah login") or (
                    fast_low == "lanjut" and self.orchestrator.state == "WAITING_HUMAN_TAKEOVER"
                ):
                    await self.orchestrator.resume_from_takeover()
                    self.start_progress_heartbeat()
                    await self.send_text(chat_id, "✅ Oke sip, gua lanjutin kerjanya!", reply_markup=MAIN_MENU_KB)
                    return

                # JALUR CEPAT PING: pesan pendek casual kayak "oy"/"bro"/"tes" NGGAK BOLEH
                # ngantre di belakang tugas panjang. Balas status langsung TANPA masuk lock,
                # biar bot nggak pernah kelihatan bisu cuma gara-gara nunggu task lain.
                _pings = (
                    "oy", "oi", "woy", "woi", "halo", "hai", "pagi", "siang", "malam",
                    "tes", "test", "ping", "bro", "nah", "yoi", "mantap", "cek",
                    "nyala", "hidup", "salam", "assalamualaikum",
                )
                if fast_low in _pings and self.orchestrator.state in ("RUNNING", "WAITING_HUMAN_TAKEOVER"):
                    import time as _pt
                    el_s = max(1, int(_pt.monotonic() - self._run_started_at)) if self._run_started_at else 1
                    if self.orchestrator.state == "WAITING_HUMAN_TAKEOVER":
                        await self.send_text(
                            chat_id,
                            "🔐 Gua lagi nunggu lu selesai login di layar.\n\n"
                            "Selesai? ketik `lanjut`. Mau lihat layarnya? ketik `/layar`.",
                            reply_markup=MAIN_MENU_KB,
                        )
                    else:
                        await self.send_text(
                            chat_id,
                            f"🟢 Ada bro, gua masih jalan (⏱️ {el_s} detik).\n"
                            f"📍 Lagi di: {self.orchestrator.live_status}\n\n"
                            "Tugas lu nggak gua batalin. `/layar` buat ngintip, `stop` buat batal.",
                            reply_markup=MAIN_MENU_KB,
                        )
                    return

                menu_or_cmd_fast = fast_text in (
                    "💬 Ngobrol AI", "📝 Kerjain Tugas Web", "🌐 Buka Web", "📸 Cek Layar",
                    "📂 Daftar File", "🔒 Keamanan", "⏹️ Stop / Menu",
                ) or fast_low.startswith("/") or fast_low in ("stop", "batal", "menu", "kunci")

                if self.orchestrator.state == "WAITING_HUMAN_TAKEOVER" and not menu_or_cmd_fast:
                    if fast_mid:
                        asyncio.create_task(self._delete_msg(chat_id, fast_mid))
                    login_res = await self.orchestrator.browser.smart_login_from_chat(
                        fast_text,
                        captcha_solver=self.orchestrator.brain.solve_captcha_image,
                    )
                    await self.send_text(
                        chat_id,
                        f"🔐 {login_res}\n🧹 Pesan sandi barusan otomatis gua hapus dari chat biar aman. Lanjut kerjain tugas!",
                        reply_markup=MAIN_MENU_KB,
                    )
                    await self.orchestrator.resume_from_takeover()
                    self.start_progress_heartbeat()
                    return

                if self.orchestrator.state == "RUNNING" and not menu_or_cmd_fast:
                    check_phrases = (
                        "?", "udah", "belum", "gimana", "kok lama", "lama", "jalan gak", "lagi ngerjain",
                        "masih", "halo", "bro", "tes", "cek", "nyangkut", "aman",
                    )
                    if len(fast_text) <= 32 and any(cp in fast_low for cp in check_phrases):
                        import time as _t
                        el_s = max(1, int(_t.monotonic() - self._run_started_at)) if self._run_started_at else 1
                        await self.send_text(
                            chat_id,
                            f"🟢 Mesin masih jalan aktif bro (⏱️ {el_s} detik berjalan)!\n"
                            f"📍 Lagi di: {self.orchestrator.live_status}\n\n"
                            "Tenang aja, tugas lu nggak gua batalin. Tap 📸 Cek Layar kalau mau ngintip posisinya, atau ketik `stop` kalau beneran mau batalin!",
                            reply_markup=MAIN_MENU_KB,
                        )
                        return

        # SERIALISASI PER-CHAT UNTUK PESAN REGULER, UPLOAD MEDIA, & PERINTAH TUGAS AGAR TIDAK SALING TABRAK!
        # PENTING: lock TIDAK BOLEH bikin bot bisu. Jika antrean macet > 25 detik,
        # buka jalur darurat supaya pesan user tetap dijawab (jangan pernah diam total!).
        lock = self._get_chat_lock(chat_id)
        acquired = False
        lock_wait_s = float(getattr(self, "CHAT_LOCK_TIMEOUT_S", 25.0))
        try:
            try:
                await asyncio.wait_for(lock.acquire(), timeout=lock_wait_s)
                acquired = True
            except asyncio.TimeoutError:
                print(f"[telegram] WARN: chat lock {chat_id} macet >{lock_wait_s:.0f}s, buka jalur darurat", flush=True)
                self._chat_locks[chat_id] = asyncio.Lock()  # reset lock yang nyangkut
                acquired = False
            if acquired:
                await self._handle_locked_message(chat_id, sender_id, from_user, msg)
            else:
                await self._handle_emergency_message(chat_id, sender_id, msg)
        except Exception as exc:
            # JANGAN PERNAH diam total: laporkan error ke user, jangan cuma ditelan log.
            print(f"[telegram] ERROR handling msg ({type(exc).__name__}): {exc}", flush=True)
            try:
                await self.send_text(
                    chat_id,
                    f"⚠️ Waduh, ada gangguan teknis waktu proses pesan lu `{str((msg.get('text') or msg.get('caption') or '[media]'))[:40]}`.\n"
                    f"Detail: {type(exc).__name__}\n\nCoba kirim ulang sebentar lagi ya bro, atau ketik /stop kalau nyangkut.",
                    reply_markup=MAIN_MENU_KB,
                )
            except Exception:
                pass
        finally:
            if acquired:
                try:
                    lock.release()
                except RuntimeError:
                    pass

    async def _silence_watchdog(self, chat_id: int, update_id: Optional[int], msg: Dict[str, Any]) -> None:
        """
        Jaring pengaman anti-bisu, DUA TAHAP (biar bot nggak pernah diem, tapi juga
        nggak asal ngeriin user pas tugasnya emang lagi lama):

          8 detik  -> pesan LEMBUT "masih mikir". Bukan error. Tandai mark_answered=False
                      supaya ini dihitung BUKAN jawaban.
          45 detik -> laporan JUJUR. Kalau mesin emang lagi RUNNING, kasih status nyata
                      (elapsed + live_status), BUKAN klaim "gangguan internal".
                      Kalau nggak running, baru bilang kemungkinan gangguan.
        """
        expected = int(update_id or 0)
        kind = "foto/file" if any(k in msg for k in ("photo", "document", "voice", "audio")) else "teks"
        # Bisa dioverride per-instance biar gampang dites (tanpa nunggu 45 detik beneran).
        soft_s = float(getattr(self, "WATCHDOG_SOFT_S", 8.0))
        hard_s = float(getattr(self, "WATCHDOG_HARD_S", 45.0))

        def _replied() -> bool:
            return (self._answered_chat.get(chat_id) or 0) >= expected

        try:
            # ---------------- TAHAP 1: pesan lembut ----------------
            await asyncio.sleep(soft_s)
            if _replied():
                return
            try:
                await self.send_text(
                    chat_id,
                    f"⏳ Pesan {kind}-nya kebaca, lagi gua proses... (udah {int(soft_s)} detik)",
                    mark_answered=False,
                )
            except Exception:
                pass

            # ---------------- TAHAP 2: laporan jujur ----------------
            await asyncio.sleep(max(0.0, hard_s - soft_s))
            if _replied():
                return

            orch = self.orchestrator
            running = bool(orch) and getattr(orch, "state", "") == "RUNNING"
            if running:
                import time as _t
                el_s = max(1, int(_t.monotonic() - self._run_started_at)) if self._run_started_at else 45
                status = str(getattr(orch, "live_status", "") or "masih diproses")
                body = (
                    f"⏳ Masih jalan bro (⏱️ {el_s} detik) — ini tugas berat, bukan macet.\n"
                    f"📍 Lagi di: {status}\n\n"
                    "Gua terus kerjain sampai kelar. Mau ngintip posisinya? ketik `/layar`.\n"
                    "Mau batal? ketik `stop`."
                )
                print(f"[telegram] WATCHDOG: update {update_id} masih jalan {el_s}s (chat {chat_id})", flush=True)
            else:
                body = (
                    f"⚠️ Pesan {kind} lu masuk tapi belum ada balasan dari sistem selama 45 detik.\n\n"
                    "Kemungkinan lagi ada gangguan internal. Coba kirim ulang, atau ketik /menu buat reset."
                )
                print(f"[telegram] WATCHDOG: update {update_id} tidak dibalas 45s (chat {chat_id})", flush=True)
            await self.send_text(chat_id, body, reply_markup=MAIN_MENU_KB)
        except Exception:
            pass

    async def _handle_emergency_message(self, chat_id: int, sender_id: int, msg: Dict[str, Any]) -> None:
        """
        Jalur darurat: dipakai saat antrean chat macet.
        PENTING: harus menangani MEDIA juga (foto/voice/document pakai field 'caption', bukan 'text'),
        supaya kiriman gambar tidak pernah berakhir tanpa balasan.
        """
        assert self.orchestrator is not None

        # Media (foto/voice/audio/document) -> proses langsung, caption ikut dipakai sebagai instruksi
        if any(k in msg for k in ("photo", "document", "voice", "audio")):
            try:
                await self._handle_media_upload(chat_id, msg)
            except Exception as exc:
                print(f"[telegram] emergency media gagal: {type(exc).__name__}: {exc}", flush=True)
                await self.send_text(
                    chat_id,
                    f"⚠️ Gagal memproses file/foto lu ({type(exc).__name__}). Coba kirim ulang ya bro.",
                    reply_markup=MAIN_MENU_KB,
                )
            return

        text = (msg.get("text") or msg.get("caption") or "").strip()
        if not text:
            # Jangan pernah diam: beri tahu user bahwa pesannya tidak terbaca
            await self.send_text(
                chat_id,
                "⚠️ Pesan lu masuk tapi isinya nggak kebaca sistem. Coba kirim ulang sebagai teks ya bro.",
                reply_markup=MAIN_MENU_KB,
            )
            return
        low = text.lower().strip()
        # Kontrol darurat tetap boleh
        if low in ("/stop", "stop", "berhenti", "batal"):
            await self._retire_active_cards("⏹️ STATUS: TERHENTI (Dihentikan pengguna)")
            await self.orchestrator.stop_goal(silent=True)
            self.chat_modes[chat_id] = "auto"
            await self._send_main_menu(chat_id, "⏹️ Proses yang lagi jalan udah dihentikan.\n\n")
            return
        if low in ("/layar", "/ss", "layar", "ss", "cek layar", "📸 cek layar"):
            await self._send_screen_snapshot(chat_id)
            return
        # Selain itu: jawab langsung lewat AI, potong antrean yang macet

        try:
            await self.orchestrator._push_chat("user", text)
            reply = await self.orchestrator.brain.quick_chat(
                text,
                self.orchestrator.chat_messages[:-1],
                user_memory_block=self.orchestrator.format_user_memory_block(),
            )
            await self.orchestrator._push_chat("agent", reply)
            if getattr(self.orchestrator.brain, "last_chat_ok", True):
                self.last_output_text[chat_id] = reply
            await self.send_text(chat_id, reply, reply_markup=MAIN_MENU_KB)
        except Exception as exc:
            await self.send_text(
                chat_id,
                f"⚠️ Jalur cepat juga kena gangguan ({type(exc).__name__}). Coba ketik ulang ya bro.",
                reply_markup=MAIN_MENU_KB,
            )


    async def _handle_locked_message(
        self,
        chat_id: int,
        sender_id: int,
        from_user: Dict[str, Any],
        msg: Dict[str, Any],
    ) -> None:
        assert self.orchestrator is not None

        # UPGRADE #2 + VOICE NOTE: HANDLE FOTO / GAMBAR / PDF / WORD / EXCEL / SUARA DARI TELEGRAM
        if "photo" in msg or "document" in msg or "voice" in msg or "audio" in msg:
            await self._handle_media_upload(chat_id, msg)
            return

        text = (msg.get("text") or msg.get("caption") or "").strip()
        if not text:
            # Bukan media, bukan teks -> beri tahu, jangan diam.
            print(f"[telegram] pesan tanpa teks & bukan media: keys={list(msg.keys())}", flush=True)
            await self.send_text(
                chat_id,
                "⚠️ Gua terima pesannya, tapi nggak ada teks/foto yang bisa diproses. Coba kirim ulang ya bro.",
                reply_markup=MAIN_MENU_KB,
            )
            return

        low = text.lower().strip()
        msg_id = msg.get("message_id")

        # PENGATURAN AI & PROXY INDONESIA LANGSUNG DARI TELEGRAM (/setting, /apikey, /proxy)
        if low in ("/setting", "/settings", "setting"):
            llm_info = self.orchestrator.llm_config.public_dict()
            px_stat = self.orchestrator.browser.proxy_summary()
            mem_cnt = len(self.orchestrator.user_memories)
            await self.send_text(
                chat_id,
                "⚙️ PENGATURAN ASISTEN LU SEKARANG:\n\n"
                f"• Otak AI: {llm_info.get('mode')}\n"
                f"• Kunci AI: {llm_info.get('masked_key') or '(belum ada)'}\n"
                f"• Memori Profil: {mem_cnt} data tersimpan (/ingat)\n"
                f"• Jalur IP Browser: {px_stat}\n"
                f"• Keamanan: {'🔒 Terkunci' if self.is_locked else '🔓 Terbuka'}\n\n"
                "🧠 Lihat/tambah data profil yang dihafal bot:\n"
                "/ingat\n\n"
                "🇮🇩 Cara pasang IP Indonesia (buat tembus web .go.id):\n"
                "/proxy host:port:username:password\n\n"
                "🧩 Punya akun WaroengProxy? Urus dari sini, nggak perlu dashboard:\n"
                "/wx — saldo & kuota GB\n"
                "/wxkey — simpan API key (sekali doang, aman)\n"
                "/wxdepo 10000 — tagihan QRIS langsung dikirim ke chat\n"
                "/wxbeli 1 — tukar saldo jadi kuota\n"
                "/wxpasang — proxy langsung nyala, password diambil otomatis\n\n"
                "Cara ganti API Key Gemini:\n"
                "/apikey KODE_API_KEY_BARU\n\n"
                "Cara segarin ulang browser:\n"
                "/reset",
                reply_markup=MAIN_MENU_KB,
            )
            return

        # FITUR MEMORI PROFIL & GAYA KERJA OTOMATIS (/ingat + bahasa santai "ingat ya..." / "hafalin...")
        natural_mem_match = re.match(
            r"^(?:tolong\s+|bro\s+|eh\s+)?(?:ingat(?:\s+ya)?|ingetin|hafalin(?:\s+ya)?|simpan\s+(?:data|profil|memori)(?:\s+gua)?|catat\s+(?:data|profil)(?:\s+gua)?)\s*[:,\-]?\s*(.+)$",
            text.strip(),
            flags=re.I | re.S,
        )
        # ==================== /stats — BUKTI PERFORMA (angka nyata) ====================
        if low in ("/stats", "stats", "/performa", "performa"):
            try:
                rep = self.orchestrator.browser.perf_report()
            except Exception as exc:
                rep = f"⚠️ Statistik belum tersedia: {type(exc).__name__}"
            await self.send_text(chat_id, rep, reply_markup=MAIN_MENU_KB)
            return

        # ==================== /search — PILIH MESIN PENCARI CHROME ====================
        if low == "/search" or low.startswith("/search ") or low in ("mesin pencari", "ganti search"):
            from agent.llm_providers import (
                SEARCH_ENGINES, SEARCH_ORDER, set_search_engine, search_order_summary,
                LAST_VISIBLE_SEARCH,
            )
            arg = text.split(None, 1)[1].strip().lower() if len(text.split(None, 1)) > 1 else ""
            if not arg:
                urut = search_order_summary()
                terakhir = LAST_VISIBLE_SEARCH.get("engine") or "-"
                jml = LAST_VISIBLE_SEARCH.get("count") or 0
                await self.send_text(
                    chat_id,
                    "🔎 MESIN PENCARI DI CHROME LU:\n\n"
                    f"• Urutan coba : {urut}\n"
                    f"• Terakhir dipakai : {terakhir} ({jml} hasil)\n\n"
                    "Bot TIDAK nyari di belakang layar — dia BUKA Chrome, ngetik "
                    "di kolom pencarian kayak manusia, lalu baca hasilnya. "
                    "Kalau mesin pertama diblokir, otomatis ganti ke berikutnya.\n\n"
                    "GANTI MESIN UTAMA (ketik salah satu):\n"
                    "`/search google` → Google (paling relevan)\n"
                    "`/search bing`   → Bing (paling tahan blokir)\n"
                    "`/search yahoo`  → Yahoo (URL paling bersih)\n\n"
                    "ℹ️ DuckDuckGo, Ecosia, Brave, Startpage TIDAK dipakai — "
                    "semuanya memblokir IP server lu (202/403/429).",
                    reply_markup=MAIN_MENU_KB,
                )
                return
            if set_search_engine(arg):
                await self.send_text(
                    chat_id,
                    f"✅ Mesin pencari utama sekarang: *{SEARCH_ENGINES[arg]['label']}*\n"
                    f"Urutan lengkap: {search_order_summary()}",
                    reply_markup=MAIN_MENU_KB,
                )
            else:
                await self.send_text(
                    chat_id,
                    "❓ Pilihannya cuma: `/search google`, `/search bing`, `/search yahoo`",
                    reply_markup=MAIN_MENU_KB,
                )
            return

        # ==================== /model — PILIH MODEL & MODE ROUTING ====================
        if low == "/model" or low.startswith("/model ") or low in ("model", "ganti model"):
            cfg_m = self.orchestrator.llm_config
            arg = text.split(None, 1)[1].strip().lower() if len(text.split(None, 1)) > 1 else ""
            if not arg:
                await self.send_text(
                    chat_id,
                    "🧠 MODEL AI LU SEKARANG:\n\n"
                    f"• Model aktif : {cfg_m.model or '(default)'}\n"
                    f"• Provider    : {cfg_m.provider}\n"
                    f"• Routing     : AUTO 3 tingkat "
                    "(pertanyaan berat → Pro, sedang → Flash, ringan → Lite)\n\n"
                    "GANTI MODEL (ketik salah satu):\n"
                    "`/model pro`      → gemini-2.5-pro (paling pinter, kuota lebih boros)\n"
                    "`/model flash`    → gemini-2.5-flash (seimbang, default)\n"
                    "`/model lite`     → gemini-2.5-flash-lite (paling hemat)\n"
                    "`/model auto`     → balik ke routing otomatis 3 tingkat\n\n"
                    "Atau model spesifik: `/model gemini-2.5-pro`",
                    reply_markup=MAIN_MENU_KB,
                )
                return

            mapping = {
                "pro": "gemini-2.5-pro",
                "flash": "gemini-2.5-flash",
                "lite": "gemini-2.5-flash-lite",
                "auto": "",
            }
            new_model = mapping.get(arg, arg)
            try:
                if new_model:
                    cfg_m.model = new_model
                    self.orchestrator._persist_llm_config() if hasattr(self.orchestrator, "_persist_llm_config") else None
                    await self.send_text(
                        chat_id,
                        f"✅ Model diganti ke *{new_model}*.\n\n"
                        "Catatan: routing otomatis tetap jalan — pertanyaan ringan bisa tetap pakai model lebih hemat.",
                        reply_markup=MAIN_MENU_KB,
                    )
                else:
                    cfg_m.model = ""
                    await self.send_text(
                        chat_id,
                        "✅ Balik ke *AUTO routing* 3 tingkat:\n"
                        "• Berat → Pro\n• Sedang → Flash\n• Ringan → Lite",
                        reply_markup=MAIN_MENU_KB,
                    )
            except Exception as exc:
                await self.send_text(
                    chat_id,
                    f"⚠️ Gagal ganti model ({type(exc).__name__}). Coba lagi ya bro.",
                    reply_markup=MAIN_MENU_KB,
                )
            return

        # ==================== /persona — ATUR NAMA & GAYA BAHASA BOT ====================
        if low == "/persona" or low.startswith("/persona ") or low in ("gaya bahasa", "ganti gaya"):
            arg = text.split(None, 1)[1].strip() if len(text.split(None, 1)) > 1 else ""
            cur = self.orchestrator.get_agent_persona()
            if not arg:
                await self.send_text(
                    chat_id,
                    "🎭 PERSONA BOT LU SEKARANG:\n\n"
                    f"{('• ' + cur) if cur else '• (belum diset — pakai gaya default: santai, gua/lu, to-the-point)'}\n\n"
                    "Mau ganti? Ketik aja, contoh:\n"
                    "`/persona nama lu Nusa, panggil gua Bos, jawab singkat tegas tanpa basa-basi`\n"
                    "`/persona balas pakai bahasa formal dan sopan`\n"
                    "`/persona lu asisten investasi yang kritis, selalu kasih angka`\n\n"
                    "Hapus persona: `/persona hapus`",
                    reply_markup=MAIN_MENU_KB,
                )
                return

            mems = self.orchestrator.user_memories
            # Buang baris persona lama
            kept = [m for m in mems if not re.match(r"^persona\s*[:\-]", m.strip(), flags=re.I)]
            if arg.lower() in ("hapus", "reset", "clear", "kosongkan"):
                mems[:] = kept
                self._save_mem_safe()
                await self.send_text(
                    chat_id,
                    "✅ Persona custom udah dihapus. Balik ke gaya default (santai, to-the-point).",
                    reply_markup=MAIN_MENU_KB,
                )
                return

            kept.append(f"Persona: {arg[:400]}")
            mems[:] = kept
            self._save_mem_safe()
            await self.send_text(
                chat_id,
                f"✅ Sip, persona baru gua pasang:\n\n• {arg[:400]}\n\n"
                "Mulai sekarang semua balasan gua ikut gaya itu. Coba tes ngobrol sekarang!",
                reply_markup=MAIN_MENU_KB,
            )
            return

        if low == "/ingat" or low.startswith("/ingat ") or natural_mem_match:
            arg = text[6:].strip() if (low == "/ingat" or low.startswith("/ingat ")) else natural_mem_match.group(1).strip()
            arg_low = arg.lower()

            if not arg or arg_low in ("list", "cek", "lihat"):
                mems = self.orchestrator.user_memories
                if not mems:
                    await self.send_text(
                        chat_id,
                        "🧠 MEMORI PROFIL & GAYA KERJA LU MASIH KOSONG!\n\n"
                        "Cara nyimpannya gampang banget, tinggal ketik bebas (bisa 1 baris atau banyak baris sekaligus):\n\n"
                        "Contoh:\n"
                        "`/ingat Nama Lengkap: Muhamad Nur Arif\n"
                        "Email: arif@gmail.com\n"
                        "No HP: 081234567890\n"
                        "Kantor: PT Travel Umrah ...\n"
                        "Alamat: Jakarta`\n\n"
                        "Atau ketik santai aja di chat: *'ingat ya bro nama lengkap gua ..., email gua ...'*\n"
                        "Nanti tiap disuruh **isi formulir web** atau **bikin surat/dokumen Word/Excel/PDF**, otomatis gua pake data itu tanpa nanya ulang!",
                        reply_markup=MAIN_MENU_KB,
                    )
                else:
                    lines = "\n".join(f"{i}. {m}" for i, m in enumerate(mems, 1))
                    kb_mem = {
                        "inline_keyboard": [
                            [{"text": "🗑️ Hapus Semua Memori", "callback_data": "clear_user_mem"}]
                        ]
                    }
                    await self.send_text(
                        chat_id,
                        f"🧠 DATA PROFIL & GAYA KERJA YANG GUA HAFAL ({len(mems)} item):\n\n"
                        f"{lines}\n\n"
                        "• Tambah/ubah data: `/ingat Email: emailbaru@gmail.com`\n"
                        "• Hapus 1 baris: `/ingat hapus 2`",
                        reply_markup=kb_mem,
                    )
                return

            if arg_low in ("reset", "hapus semua", "clear", "kosongkan"):
                self.orchestrator.clear_user_memories()
                await self.send_text(chat_id, "🗑️ Sip, semua memori profil lu udah dikosongkan bersih!", reply_markup=MAIN_MENU_KB)
                return

            del_m = re.match(r"^(?:hapus|del|delete|buang)\s+(\d+)$", arg_low)
            if del_m:
                removed = self.orchestrator.remove_user_memory(int(del_m.group(1)))
                if removed:
                    await self.send_text(chat_id, f"🗑️ Dihapus dari memori: `{removed}`", reply_markup=MAIN_MENU_KB)
                else:
                    await self.send_text(chat_id, "Nomor urut memori nggak ketemu bro. Ketik `/ingat` buat lihat daftarnya!", reply_markup=MAIN_MENU_KB)
                return

            saved_items = self.orchestrator.add_user_memories(arg)
            recap = "\n".join(f"• {x}" for x in saved_items)
            await self.send_text(
                chat_id,
                f"🧠 Sip bro, udah masuk ke otak gua ({len(self.orchestrator.user_memories)} total memori tersimpan):\n\n"
                f"{recap}\n\n"
                "Mulai sekarang tiap lu nyuruh **isi form di web** (*'isi form ini pake data gua'*) atau **bikin surat/dokumen**, langsung otomatis gua pake! Ketik `/ingat` kapan aja buat ngecek.",
                reply_markup=MAIN_MENU_KB,
            )
            return

        # ============================================================== #
        # WAROENGPROXY — kelola akun proxy langsung dari Telegram
        # (tanpa dashboard, tanpa token yang bisa hilang)
        # ============================================================== #
        if low.startswith("/wx"):
            from agent.waroengproxy import (
                WaroengProxy,
                WaroengProxyError,
                format_rupiah,
                render_qris_png,
            )

            sec_dir = getattr(self, "_sec_dir", None) or os.getenv("BROWSER_PROFILE_DIR", "") or "/data"

            def _wx():
                return WaroengProxy(sec_dir)

            _WX_HELP = (
                "🧩 **WaroengProxy — kontrol penuh dari sini**\n\n"
                "`/wx` — ringkasan saldo & kuota GB\n"
                "`/wxkey <API_KEY>` — simpan API key (sekali, aman)\n"
                "`/wxtoken <TOKEN>` — simpan token akses (sekali)\n"
                "`/wxbeli <GB>` — tukar saldo jadi kuota\n"
                "`/wxdepo <nominal>` — tagihan QRIS (min Rp10.000)\n"
                "`/wxpasang` — ambil password + langsung pasang proxy\n"
                "`/wxcek` — status deposit & IP keluar\n\n"
                "💡 API key dibuat di dashboard menu **Akses API**. "
                "Setelah disimpan, password proxy nggak perlu lu ingat lagi."
            )

            try:
                arg = text[len("/wx"):].strip()
                sub, _, rest = arg.partition(" ")
                sub = sub.lower().strip()
                rest = rest.strip()

                # ---------- /wxkey ----------
                if sub == "key":
                    if not rest:
                        await self.send_text(chat_id, "Format: `/wxkey wxk_live_xxxxxxxx`")
                        return
                    register_runtime_secret(rest)
                    _wx().save_api_key(rest)
                    try:
                        await self._delete_msg(chat_id, msg_id)
                    except Exception:
                        pass
                    info = _wx().snapshot()
                    await self.send_text(
                        chat_id,
                        "✅ API key tersimpan di volume `/data`. Pesan berisi key-nya udah gua hapus.\n\n"
                        f"Saldo: **{format_rupiah(info.get('balance'))}**\n"
                        f"Kuota sisa: **{info.get('gb_left')} GB**",
                    )
                    return

                # ---------- /wxtoken ----------
                if sub == "token":
                    if not rest:
                        await self.send_text(
                            chat_id,
                            "Format: `/wxtoken TOKEN_AKSES_LU`\n\n"
                            "Token ini yang dipakai login ke dashboard. Gua simpan di volume "
                            "`/data` biar nggak ilang lagi kayak kemarin.",
                        )
                        return
                    register_runtime_secret(rest)
                    _wx().save_token(rest)
                    try:
                        await self._delete_msg(chat_id, msg_id)
                    except Exception:
                        pass
                    await self.send_text(
                        chat_id,
                        "✅ Token akses tersimpan permanen di volume `/data`. Pesan berisi tokennya udah gua hapus.",
                    )
                    return

                # ---------- /wxpasang (ambil kredensial + langsung pasang) ----------
                if sub in ("pasang", "install", "pakai"):
                    client = _wx()
                    code = client.ready_proxy_code()
                    res = await self.orchestrator.browser.configure_proxy(code)
                    ip_info = res.get("ip_info") or "?"

                    used = res.get("username") or ""
                    await self.send_text(
                        chat_id,
                        "🔌 **Proxy WaroengProxy dipasang otomatis**\n\n"
                        "Kredensial diambil langsung dari API mereka — nggak perlu "
                        "lu salin password manual.\n\n"
                        f"🌍 IP keluar: `{ip_info}`\n"
                        f"🏷️ Sesi: `{used}`",
                    )
                    if "Indonesia" in ip_info or "ID ·" in ip_info:
                        await self.send_text(
                            chat_id,
                            "✅ **PROXY JALAN.** Coba lagi buka situs .go.id sekarang — "
                            "403 CloudFront-nya harusnya udah hilang.",
                        )
                    else:
                        await self.send_text(
                            chat_id,
                            "⚠️ Proxy terpasang tapi IP keluar belum Indonesia. "
                            "Pakai `/wx` buat cek kuota — kalau 0 GB, lu harus beli dulu.",
                        )
                    return

                # ---------- /wxbeli ----------
                if sub in ("beli", "buy", "gb"):
                    if not rest:
                        await self.send_text(chat_id, "Format: `/wxbeli 1` (harga Rp10.000/GB)")
                        return
                    try:
                        gb = float(rest.replace(",", "."))
                    except ValueError:
                        await self.send_text(chat_id, "❌ Jumlah GB harus angka. Contoh: `/wxbeli 1`")
                        return
                    client = _wx()
                    try:
                        res = client.buy_gb(gb)
                    except WaroengProxyError as exc:
                        msg = str(exc)
                        if "402" in msg or "Saldo kurang" in msg:
                            await self.send_text(
                                chat_id,
                                f"💸 {msg}\n\n"
                                "Isi saldo dulu pakai `/wxdepo 10000` — gua kirim QRIS-nya ke sini.",
                            )
                        else:
                            await self.send_text(chat_id, f"❌ Gagal beli GB: {msg}")
                        return
                    await self.send_text(
                        chat_id,
                        "✅ **Kuota kebeli.**\n\n"
                        f"+{res.get('gb_added')} GB · kepotong {format_rupiah(res.get('charged'))}\n"
                        f"Saldo sisa: **{format_rupiah(res.get('balance'))}**\n\n"
                        "Lanjut `/wxpasang` biar proxy langsung nyala.",
                    )
                    return

                # ---------- /wxdepo ----------
                if sub in ("depo", "deposit", "topup", "isi"):
                    amount = 10000
                    if rest:
                        try:
                            amount = int(re.sub(r"[^\d]", "", rest) or "10000")
                        except ValueError:
                            amount = 10000
                    if amount < 10000:
                        await self.send_text(chat_id, "❌ Deposit minimal Rp10.000.")
                        return
                    dep = _wx().create_qris_deposit(amount)
                    pay_url = dep.get("pay_url") or ""
                    qr_payload = dep.get("qris") or ""
                    caption = (
                        f"💳 **Tagihan QRIS {format_rupiah(amount)}**\n\n"
                        f"ID: `{dep.get('id')}`\n"
                        "Scan pakai e-wallet / m-banking apa pun.\n"
                        "Berlaku **30 menit**.\n\n"
                        "Habis bayar, saldo masuk otomatis. Cek pakai `/wx`."
                    )
                    qr_path = render_qris_png(
                        qr_payload or pay_url, os.path.join("/tmp", f"qris_{dep.get('id')}.png")
                    )
                    if qr_path and Path(qr_path).exists():
                        try:
                            _qr_b64 = base64.b64encode(Path(qr_path).read_bytes()).decode()
                            await self.send_photo_b64(chat_id, _qr_b64, caption)
                            return
                        except Exception:
                            pass
                    await self.send_text(chat_id, caption + (f"\n\n🔗 {pay_url}" if pay_url else ""))
                    return

                # ---------- /wxcek ----------
                if sub in ("cek", "status", "check"):
                    client = _wx()
                    deps = client.deposits()[:3]
                    lines = ["🧾 **Deposit terakhir**\n"]
                    for d in deps:
                        status_icon = {"paid": "✅", "pending": "⏳", "expired": "⌛", "cancelled": "❌"}.get(
                            str(d.get("status")), "•"
                        )
                        lines.append(
                            f"{status_icon} `{d.get('id')}` · {format_rupiah(d.get('amount'))} · {d.get('status')}"
                        )
                    if not deps:
                        lines.append("Belum ada deposit.")
                    try:
                        ip_info = await self.orchestrator.browser.check_exit_ip()
                    except Exception:
                        ip_info = "tidak dicek"
                    lines.append(f"\n🌍 IP keluar sekarang: `{ip_info}`")
                    await self.send_text(chat_id, "\n".join(lines))
                    return

                # ---------- /wx & /wxhelp ----------
                if sub in ("", "help", "status", "akun"):
                    client = _wx()
                    if not client.load_api_key():
                        await self.send_text(chat_id, _WX_HELP)
                        return
                    info = client.snapshot()
                    total = info.get("gb_purchased")
                    left = info.get("gb_left")
                    balance = info.get("balance")
                    warn = ""
                    try:
                        if float(left or 0) <= 0:
                            warn = (
                                "\n\n⚠️ **Kuota 0 GB — proxy nggak bisa jalan.**\n"
                                f"Saldo lu {format_rupiah(balance)}. "
                                "Kalau cukup, `/wxbeli 1` langsung ngisi kuota."
                            )
                    except Exception:
                        pass
                    await self.send_text(
                        chat_id,
                        "🧩 **Akun WaroengProxy**\n\n"
                        f"🆔 `{info.get('id')}`\n"
                        f"💰 Saldo: **{format_rupiah(balance)}**\n"
                        f"📦 Kuota: **{left} GB** sisa (dari {total} GB)\n"
                        f"📉 Terpakai: {info.get('gb_used')} GB" + warn,
                    )
                    return

                await self.send_text(chat_id, _WX_HELP)
                return
            except WaroengProxyError as exc:
                await self.send_text(chat_id, f"❌ {exc}")
                return
            except Exception as exc:
                await self.send_text(chat_id, f"❌ Error WaroengProxy: {str(exc)[:200]}")
                return

        if low == "/proxy" or low.startswith("/proxy "):
            arg = text[6:].strip() if len(text) > 6 else ""
            if not arg or arg.lower() in ("cek", "status", "info", "ip"):
                wait_id = await self.send_text(chat_id, "🌐 Mengecek lokasi IP jalur browser sekarang...")
                ip_now = await self.orchestrator.browser.check_exit_ip()
                px_stat = self.orchestrator.browser.proxy_summary()
                _low_ip = (ip_now or "").lower()
                # NEGARA adalah penentu utama. Daftar ISP datacenter hanya dipakai
                # sebagai cadangan, dan kata "hosting"/"datacenter" TIDAK lagi dicocokkan
                # karena ip-api memberi flag hosting=false untuk Railway dan
                # hosting=true untuk IP rumahan MyRepublic Indonesia.
                _is_id = "indonesia" in _low_ip
                _DC_NAMES = (
                    "railway", "amazon", "aws", "google cloud", "gcp", "azure",
                    "digitalocean", "linode", "ovh", "hetzner", "vultr",
                    "contabo", "oracle cloud", "alibaba cloud",
                )
                _dc_hit = next((k for k in _DC_NAMES if k in _low_ip), "")
                _proxy_on = bool(getattr(self.orchestrator.browser, "proxy_config", None))
                if _is_id:
                    _verdict = (
                        "✅ PROXY JALAN — IP Indonesia terdeteksi.\n"
                        "Web .go.id (termasuk All Indonesia) harusnya bisa dibuka."
                    )
                elif _dc_hit or not _proxy_on:
                    _verdict = (
                        "❌ PROXY BELUM AKTIF — IP lu masih server luar/datacenter.\n"
                        "Situs .go.id seperti All Indonesia AKAN TETAP DITOLAK (403) sampai proxy Indonesia terpasang."
                    )
                else:
                    _verdict = (
                        "⚠️ PROXY AKTIF TAPI BUKAN INDONESIA — IP keluar di luar Indonesia.\n"
                        "Ganti kode proxy dengan yang dikunci Indonesia, contoh:\n"
                        "  `/proxy host:port:user-cc-ID-s-sesi1-ttl-3600:pass`"
                    )
                msg_px = (
                    "🇮🇩 STATUS JALUR IP BROWSER:\n\n"
                    f"• Mode Proxy: {px_stat}\n"
                    f"• IP Keluar Saat Ini: {ip_now}\n\n"
                    f"📌 VERDICT: {_verdict}\n\n"
                    "💡 Cara Aktifkan IP Indonesia (tembus Siskopatuh / web .go.id):\n"
                    "Tinggal tempel kode proxy dari penyedia Proxy Residential Indo (format apa aja langsung kebaca otomatis):\n"
                    "  `/proxy host:port:user:pass`\n"
                    "  atau `/proxy http://user:pass@host:port`\n"
                    "  atau `/proxy socks5://user:pass@host:port`\n\n"
                    "🔌 Cara matikan proxy (balik gratis Singapore):\n"
                    "  `/proxy off`"
                )
                if wait_id:
                    await self._edit_text(chat_id, wait_id, msg_px)
                else:
                    await self.send_text(chat_id, msg_px, reply_markup=MAIN_MENU_KB)
                return

            # Hapus pesan berisi kredensial proxy dari riwayat chat biar aman!
            if msg_id and arg.lower() not in ("off", "mati", "hapus", "none", "reset", "matikan"):
                asyncio.create_task(self._delete_msg(chat_id, msg_id))

            wait_id = await self.send_text(chat_id, "🔄 Memasang jalur jaringan baru ke browser & mengecek lokasi IP...")
            try:
                await self.orchestrator.stop_goal(silent=True)
                res_px = await self.orchestrator.browser.configure_proxy(arg)
                if res_px.get("enabled"):
                    done_txt = (
                        "✅ JALUR PROXY BERHASIL DIPASANG!\n"
                        "🧹 Pesan kode proxy lu tadi otomatis gua hapus dari chat biar aman.\n\n"
                        f"• Server Proxy: {res_px.get('server')}\n"
                        f"• Lokasi IP Browser Sekarang: {res_px.get('ip_info')}\n\n"
                        "(Kuota super irit: cuma halaman browser yang lewat proxy, iklan/video otomatis diblokir, dan AI Gemini nggak makan kuota proxy!).\n"
                        "Gas langsung ketik perintah buka Siskopatuh atau web apa aja!"
                    )
                else:
                    done_txt = (
                        "🔌 Proxy dimatikan — Browser balik ke IP server biasa (BUKAN Indonesia).\n"
                        f"• Lokasi IP Sekarang: {res_px.get('ip_info')}"
                    )
                if wait_id:
                    await self._edit_text(chat_id, wait_id, done_txt)
                else:
                    await self.send_text(chat_id, done_txt, reply_markup=MAIN_MENU_KB)
            except Exception as px_exc:
                err_txt = f"⚠️ Gagal memasang proxy: {px_exc}"
                if wait_id:
                    await self._edit_text(chat_id, wait_id, err_txt)
                else:
                    await self.send_text(chat_id, err_txt, reply_markup=MAIN_MENU_KB)
            return

        if low.startswith("/apikey "):
            new_k = text.split(None, 1)[1].strip()
            self.orchestrator.llm_config.update("gemini", "gemini-3.5-flash", new_k, "")
            await self.send_text(chat_id, "✅ Mantap! API Key Gemini baru udah langsung aktif!", reply_markup=MAIN_MENU_KB)
            return

        if low in ("/reset", "reset browser"):
            await self.orchestrator.stop_goal(silent=True)
            await self.orchestrator.browser.stop()
            await self.orchestrator.browser.ensure_alive()
            await self.send_text(chat_id, "🔄 Browser server berhasil di-refresh bersih!", reply_markup=MAIN_MENU_KB)
            return

        # 0. MENU KEAMANAN / KUNCI PRIBADI
        if text == "🔒 Keamanan" or low in ("/kunci", "kunci", "/id", "/lock"):
            if low in ("/kunci", "kunci", "/lock") and not self.is_locked:
                self._lock_owner(sender_id, from_user)
            await self._send_security_panel(chat_id, sender_id)
            return

        # 1. START / MENU / STOP
        if low in ("/start", "/menu", "menu"):
            self.chat_modes[chat_id] = "auto"
            await self._send_main_menu(chat_id, "Halo bro! 👋 ")
            return

        if text == "⏹️ Stop / Menu" or low in ("/stop", "stop", "berhenti", "batal"):
            await self.orchestrator.stop_goal(silent=True)
            self.chat_modes[chat_id] = "auto"
            await self._send_main_menu(chat_id, "⏹️ Proses yang lagi jalan udah dihentikan.\n\n")
            return

        # 2. LANJUT SETELAH LOGIN (Hanya jika memang sedang menunggu takeover login!)
        if low in ("/lanjut", "udah login", "sudah login") or (low == "lanjut" and self.orchestrator.state == "WAITING_HUMAN_TAKEOVER"):
            await self.orchestrator.resume_from_takeover()
            await self.send_text(chat_id, "✅ Oke sip, gua lanjutin kerjanya!", reply_markup=MAIN_MENU_KB)
            return

        # 3. CEK LAYAR SEKARANG
        if text == "📸 Cek Layar" or low in ("/layar", "/ss", "layar", "ss", "cek layar"):
            await self._send_screen_snapshot(chat_id)
            return

        # 4. DAFTAR & KELOLA FILE TUGAS
        if text == "📂 Daftar File" or low in ("/file", "/files", "daftar file"):
            flist = self.orchestrator.file_manager.list_files()
            if not flist:
                await self.send_text(chat_id, "📂 Belum ada file di folder tugas bro.", reply_markup=MAIN_MENU_KB)
                return
            kb_rows = [
                [
                    {"text": f"📥 {f['name'][:26]} ({f['size']} B)", "callback_data": f"dl_file:{f['name'][:48]}"},
                    {"text": "🗑️ Hapus", "callback_data": f"rm_file:{f['name'][:48]}"},
                ]
                for f in flist[:10]
            ]
            await self.send_text(
                chat_id,
                "📂 Kelola File di Workspace (tap 📥 buat download atau 🗑️ buat hapus):",
                reply_markup={"inline_keyboard": kb_rows},
            )
            return

        # Periksa status pekerjaan terakhir yang tersimpan di TaskStateStore
        if low in ("/status_tugas", "/riwayat_tugas"):
            latest_t = self.orchestrator.task_store.get_latest_task()
            if not latest_t:
                await self.send_text(chat_id, "📋 Belum ada riwayat tugas yang tercatat.", reply_markup=MAIN_MENU_KB)
            else:
                ver_s = (latest_t.get("verification_result") or {}).get("summary") or "-"
                txt_st = (
                    f"📋 STATUS TUGAS TERAKHIR ({latest_t.get('task_id')})\n"
                    f"• Nama: {latest_t.get('title')}\n"
                    f"• Status: {latest_t.get('status')}\n"
                    f"• Langkah Selesai: {len(latest_t.get('completed_steps', []))} | Gagal: {len(latest_t.get('failed_steps', []))}\n"
                    f"• URL Terverifikasi: {latest_t.get('last_verified_url') or '-'}\n"
                    f"• Verifikasi: {ver_s}"
                )
                await self.send_text(chat_id, txt_st, reply_markup=MAIN_MENU_KB)
            return

        # Backward compatibility bila tombol/command lama ditekan
        if text in ("💬 Ngobrol AI", "📝 Kerjain Tugas Web") or low in ("/ngobrol", "/tugas"):
            self.chat_modes[chat_id] = "auto"
            await self.send_text(
                chat_id,
                "⚡ Sekarang udah 100% Otomatis bro — nggak perlu pencet mode dulu! Langsung ketik aja mau ngobrol atau mau nyuruh kerjain tugas web apa!",
                reply_markup=MAIN_MENU_KB,
            )
            return

        if text == "🌐 Buka Web" or low == "/buka":
            await self.orchestrator.stop_goal(silent=True)
            self.chat_modes[chat_id] = "open_web"
            await self.send_text(
                chat_id,
                "🌐 Langsung ketik alamat link atau nama website-nya bro:",
                reply_markup=MAIN_MENU_KB,
            )
            return

        # ==================== PENANGANAN JUJUR PERINTAH "LANJUT" ====================
        resume_phrases = ("lanjut", "lanjut bro", "lanjutin", "terusin", "lanjutkan", "teruskan", "gas lanjut")
        if low in resume_phrases:
            res_ctx = self.orchestrator.task_store.get_resumable_context()
            if not res_ctx:
                latest_t = self.orchestrator.task_store.get_latest_task()
                if latest_t and latest_t.get("status") == "BERHASIL":
                    await self.send_text(
                        chat_id,
                        "✅ Tugas sebelumnya udah selesai tuntas bro! Langsung ketik aja perintah baru yang mau dikerjain.",
                        reply_markup=MAIN_MENU_KB,
                    )
                else:
                    await self.send_text(
                        chat_id,
                        "📋 Belum ada tugas terjeda yang bisa dilanjutin saat ini bro. Langsung ketik aja perintah baru yang mau dikerjain!",
                        reply_markup=MAIN_MENU_KB,
                    )
                return
            import time as _t
            self._run_started_at = _t.monotonic()
            self._last_step_num = 1
            res_title = str(res_ctx.get("initial_instruction") or "tugas terakhir")[:110]
            self._last_thought = "Melanjutkan dari checkpoint terverifikasi terakhir..."
            init_card = (
                "🟢 MELANJUTKAN TUGAS TERJEDA · ⏱️ 0 dtk\n"
                f"🎯 Tugas: {res_title}\n"
                "📍 Aktivitas: Melanjutkan dari checkpoint terverifikasi terakhir..."
            )
            await self._begin_new_agent_card(chat_id, init_card, reply_markup=self._running_inline_kb())
            await self.orchestrator.start_goal("lanjut")
            self.start_progress_heartbeat()
            return

        # ==================== AUTO-ROUTER PINTAR (TANPA PENCET MODE DULU!) ====================
        mode, routed_text = await self._detect_auto_route(chat_id, text, low)
        text = routed_text

        if mode == "open_web":
            import time as _t
            t_open = _t.monotonic()
            asyncio.create_task(self._send_chat_action(chat_id, "typing"))
            wait_mid = await self.send_text(
                chat_id,
                f"Bentar, gua buka {text} dulu...",
            )
            target_url = await self.orchestrator.brain.resolve_website_url(text)
            asyncio.create_task(self._send_chat_action(chat_id, "upload_photo"))
            nav_msg = await self.orchestrator.browser.navigate(target_url)
            self.chat_modes[chat_id] = "auto"
            el_open = max(1, int(_t.monotonic() - t_open))
            nav_failed = (
                nav_msg.startswith("[UNREACHABLE_SITE]")
                or nav_msg.startswith("[BLOCKED_BY_SITE]")
                or nav_msg.startswith("❌")
                or "menolak koneksi" in nav_msg.lower()
                or "tidak merespons" in nav_msg.lower()
            )
            if nav_failed:
                # Bedakan pesan: situs mati vs situs memblokir IP datacenter
                if nav_msg.startswith("[BLOCKED_BY_SITE]"):
                    clean_nav = nav_msg.replace("[BLOCKED_BY_SITE]", "").strip()
                    head_txt = f"🚫 SITUSNYA HIDUP, TAPI BLOKIR IP SERVER ({el_open} dtk)"
                else:
                    clean_nav = nav_msg.replace("[UNREACHABLE_SITE]", "").strip()
                    head_txt = f"❌ GAGAL MEMBUKA WEB ({el_open} dtk)"
                full_err = f"{head_txt}\n{clean_nav}"
                if wait_mid:
                    await self._edit_text(chat_id, wait_mid, full_err)
                else:
                    await self.send_text(chat_id, full_err, reply_markup=MAIN_MENU_KB)
                return

            b64 = await self.orchestrator.browser.refresh_frame()
            if wait_mid:
                await self._edit_text(
                    chat_id,
                    wait_mid,
                    f"✅ SELESAI DIBUKA ({el_open} dtk)!\n🌐 {nav_msg}",
                )
            if b64:
                await self.send_photo_b64(
                    chat_id,
                    b64,
                    f"🖥️ {nav_msg}\n\n"
                    "Tinggal ketik aja langsung di chat kalau mau nyuruh gua klik/isi/cari/rangkum sesuatu di halaman ini!",
                    reply_markup=self._live_browser_inline_kb(include_task_btn=False),
                )
            return

        if mode == "chat":
            # SAPAAN SINGKAT -> balas manusiawi INSTAN (0 network call, 0 detik).
            # Ini yang bikin bot kerasa "hidup", bukan kayak sistem yang mikir 5 detik buat jawab "oy".
            if self._is_greeting_only(low):
                await self._push_safe("user", text)
                greet_reply = self._instant_greeting_reply(low)
                await self._push_safe("agent", greet_reply)
                asyncio.create_task(self._send_chat_action(chat_id, "typing"))
                await self.send_text(chat_id, greet_reply, reply_markup=MAIN_MENU_KB)
                return

            # Deteksi format file yang diminta user (Word / Excel / PDF) secara fleksibel
            req_fmt = ""
            if re.search(r"\b(pdf|\.pdf)\b", low):
                req_fmt = "pdf"
            elif re.search(r"\b(excel|xlsx|\.xlsx|spreadsheet)\b", low):
                req_fmt = "xlsx"
            elif re.search(r"\b(word|docx|\.docx)\b", low):
                req_fmt = "docx"

            # KASUS A: User minta KONVERSI / KIRIM ULANG file yang barusan dibuat (contoh: "ke pdf", "jadiin excel", "mana pdf nama gua nya?")
            is_followup_convert = bool(
                req_fmt
                and (
                    len(low.split()) <= 6
                    or any(
                        p in low
                        for p in (
                            "ke pdf", "ke word", "ke excel", "jadi pdf", "jadi word", "jadi excel",
                            "jadiin pdf", "jadiin word", "jadiin excel", "ubah ke", "konversi", "convert",
                            "mana pdf", "mana word", "mana excel", "mana file", "kirim pdf", "kirim file",
                            "versi pdf", "versi word", "versi excel",
                        )
                    )
                )
                and not any(
                    new_w in low
                    for new_w in ("bikinin ", "buatkan ", "bikin ", "buat ", "tulis ", "tuliskan ", "jelaskan ", "apa bedanya ")
                )
            )
            if is_followup_convert:
                asyncio.create_task(self._send_chat_action(chat_id, "upload_document"))
                fm = self.orchestrator.file_manager
                user_files = [
                    f for f in fm.list_files()
                    if f["name"] not in ("profil_pengajuan.json", "catatan_workspace.md")
                ]
                src_content = ""
                stem_name = ""
                # 1) Hanya ambil file di workspace bila namanya disebut eksplisit oleh user
                for uf in user_files:
                    st = Path(uf["name"]).stem.lower()
                    if len(st) >= 3 and st in low:
                        stem_name = Path(uf["name"]).stem
                        if Path(uf["name"]).suffix.lower().lstrip(".") == req_fmt:
                            fpath = fm.get_file_path(uf["name"])
                            await self.send_document(chat_id, fpath.name, fpath.read_bytes(), f"📄 Ini file {fpath.name} lu bro!")
                            return
                        src_content = fm.read_file(uf["name"])
                        break
                # 2) Utamakan output teks valid terakhir di sesi chat ini
                if not src_content:
                    src_content = self.last_output_text.get(chat_id) or ""
                # 3) Atau file yang baru saja dibuat pada run terakhir sesi ini (bukan file lama acak!)
                if not src_content and self.orchestrator._created_files_this_run:
                    recent_f = self.orchestrator._created_files_this_run[-1]
                    stem_name = Path(recent_f).stem
                    if Path(recent_f).suffix.lower().lstrip(".") == req_fmt:
                        fpath = fm.get_file_path(recent_f)
                        await self.send_document(chat_id, fpath.name, fpath.read_bytes(), f"📄 Ini file {fpath.name} lu bro!")
                        return
                    src_content = fm.read_file(recent_f)
                # 4) Hanya gunakan memori profil jika user eksplisit menyebut profil/data diri
                if not src_content and self.orchestrator.user_memories and any(pk in low for pk in ("profil", "data gua", "biodata")):
                    src_content = "\n".join(self.orchestrator.user_memories)
                    stem_name = "data_profil"

                if src_content.strip():
                    from datetime import datetime as _dt
                    out_stem = stem_name or f"dokumen_{_dt.now().strftime('%H%M%S')}"
                    saved = fm.export_formatted(out_stem, src_content, req_fmt)
                    fpath = fm.get_file_path(saved["name"])
                    await self.send_document(
                        chat_id,
                        fpath.name,
                        fpath.read_bytes(),
                        f"Nih, udah jadi .{req_fmt.upper()}: {fpath.name}",
                    )
                    return

                await self.send_text(
                    chat_id,
                    f"📄 Belum ada teks atau hasil kerjaan terbaru di sesi ini buat dijadiin .{req_fmt.upper()} bro. "
                    "Minta bikinin isinya dulu atau sebut nama file yang mau dikonversi ya!",
                    reply_markup=MAIN_MENU_KB,
                )
                return

            # KASUS B: Ngobrol biasa ATAU minta dibuatkan dokumen baru (Word / Excel / PDF)
            asyncio.create_task(self._send_chat_action(chat_id, "upload_document" if req_fmt else "typing"))
            await self.orchestrator._push_chat("user", text)
            prompt_for_ai = (
                f"{text}\n\n(INSTRUKSI SISTEM: Tulis HANYA isi naskah/tabel dokumennya saja secara bersih dan lengkap tanpa kata pengantar obrolan dan TANPA link download palsu, karena sistem otomatis mengubah teks balasanmu menjadi file .{req_fmt.upper()} asli!)"
                if req_fmt and not any(q in low for q in ("apa itu ", "bedanya ", "cara buka "))
                else text
            )
            reply = await self.orchestrator.brain.quick_chat(
                prompt_for_ai,
                self.orchestrator.chat_messages[:-1],
                user_memory_block=self.orchestrator.format_user_memory_block(),
            )
            # Sapu bersih kalau-kalau AI masih menulis link halusinasi sandbox:/mnt/data/...
            reply = re.sub(r"\[[^\]]*\]\(sandbox:[^\)]+\)", "", reply).strip()
            await self.orchestrator._push_chat("agent", reply)
            chat_ok = bool(getattr(self.orchestrator.brain, "last_chat_ok", True))

            if not chat_ok:
                # JANGAN ekspor pesan error AI menjadi file PDF/Word/Excel & JANGAN timpa last_output_text!
                await self.send_text(chat_id, reply, reply_markup=MAIN_MENU_KB)
                return

            self.last_output_text[chat_id] = reply

            if req_fmt and not any(q in low for q in ("apa itu pdf", "apa itu excel", "apa itu word")):
                from datetime import datetime as _dt
                m_fn = re.search(r"([a-zA-Z0-9_\-]{2,40})\.(?:pdf|docx|xlsx)\b", text)
                stem_new = m_fn.group(1) if m_fn else f"dokumen_{_dt.now().strftime('%H%M%S')}"
                saved = self.orchestrator.file_manager.export_formatted(stem_new, reply, req_fmt)
                fpath = self.orchestrator.file_manager.get_file_path(saved["name"])
                await self.send_document(chat_id, fpath.name, fpath.read_bytes(), f"Nih file .{req_fmt.upper()} lu: {fpath.name}")
                return

            if len(reply) >= 90:
                export_kb = {
                    "inline_keyboard": [
                        [
                            {"text": "📘 Word (.docx)", "callback_data": "exp:docx"},
                            {"text": "📗 Excel (.xlsx)", "callback_data": "exp:xlsx"},
                            {"text": "📕 PDF (.pdf)", "callback_data": "exp:pdf"},
                        ]
                    ]
                }
                await self._stream_reply(chat_id, reply, reply_markup=export_kb)
            else:
                await self._stream_reply(chat_id, reply, reply_markup=MAIN_MENU_KB)
            return

        # Mode "agent" (Kerjain Tugas Web)
        import time as _t
        self._run_started_at = _t.monotonic()
        self._last_step_num = 1
        self._last_thought = "Memahami perintah & menyiapkan browser..."
        init_card = (
            f"Oke, gua kerjain: {text[:130]}\n"
            "Lagi gua siapin dulu..."
        )
        await self._begin_new_agent_card(chat_id, init_card, reply_markup=self._running_inline_kb())
        await self.orchestrator.start_goal(text)
        self.start_progress_heartbeat()

    # Sapaan / panggilan super singkat: WAJIB dibalas cepat, jangan lewat klasifikasi AI (bikin lambat).
    _GREETING_TOKENS = frozenset(
        {"oy", "oi", "woy", "p", "pp", "ping", "tes", "test", "halo", "hallo", "hai", "hi", "hey", "heh",
         "bro", "bg", "bang", "bos", "min", "gan", "sis", "mas", "assalamualaikum", "salam", "pagi",
         "siang", "sore", "malam", "p", "halobro", "halo bro"}
    )

    def _instant_greeting_reply(self, low: str) -> str:
        """Balasan sapaan yang variatif & manusiawi — tanpa nunggu AI (biar kerasa responsif)."""
        import random as _rnd

        hour = __import__("datetime").datetime.now().hour
        if hour < 11:
            waktu = "pagi"
        elif hour < 15:
            waktu = "siang"
        elif hour < 19:
            waktu = "sore"
        else:
            waktu = "malam"

        # Sapaan yang lebih personal kalau ada nama di memori profil
        nama = ""
        try:
            for mem in (self.orchestrator.user_memories if self.orchestrator else []):
                m = re.search(r"nama(?:\s+lengkap)?\s*[:\-]\s*([A-Za-z][A-Za-z\s\.]{1,30})", mem, flags=re.I)
                if m:
                    nama = m.group(1).strip().split()[0].title()
                    break
        except Exception:
            nama = ""

        sapa = f"{waktu}{', ' + nama if nama else ''}"
        varian = [
            f"Halo {sapa}! Gua di sini. Mau ngapain hari ini — ngobrol, nyari sesuatu, atau ada yang mau gua kerjain di web?",
            f"Yo, {sapa}. Siap bantu. Ceritain aja mau lu apain.",
            f"Halo {sapa} bro! Masih idup nih gua. Ada yang bisa dibantu?",
            f"{waktu.title()}{', ' + nama if nama else ' bro'}! Gua on. Mau mulai dari mana?",
        ]
        return _rnd.choice(varian)

    def _save_mem_safe(self) -> None:
        """Simpan memori profil tanpa pernah melempar exception ke handler chat."""
        try:
            if self.orchestrator is not None:
                self.orchestrator._save_user_memories()
        except Exception as exc:
            print(f"[telegram] gagal simpan memori: {type(exc).__name__}", flush=True)

    async def _push_safe(self, role: str, text: str) -> None:
        """_push_chat yang tidak pernah melempar exception (biar chat history bukan penyebab bot bisu)."""
        try:
            if self.orchestrator is not None:
                await self.orchestrator._push_chat(role, text)
        except Exception:
            pass

    @classmethod
    def _is_greeting_only(cls, low: str) -> bool:
        """True jika pesan cuma sapaan/panggilan singkat tanpa instruksi apa pun."""
        tokens = [t for t in re.split(r"[\s,!\.\?]+", (low or "").strip()) if t]
        return bool(tokens) and len(tokens) <= 3 and all(t in cls._GREETING_TOKENS for t in tokens)

    async def _detect_auto_route(self, chat_id: int, text: str, low: str) -> tuple[str, str]:
        """
        Router otomatis pintar 2-lapis (0ms aturan pasti + <0.4s AI untuk kalimat abu-abu)
        supaya user CUKUP KETIK BEBAS tanpa perlu menekan tombol mode apa pun terlebih dahulu!
        """
        # 0. SAPAAN SINGKAT ("oy", "p", "halo") -> langsung chat cepat, 0ms, jangan lewat AI classifier.
        if self._is_greeting_only(low):
            return ("chat", text)

        # 1. Perintah "lanjut" / "terusin" hanya meresume bila benar-benar ada checkpoint terjeda di TaskStateStore
        if low in ("lanjut", "lanjut bro", "lanjutin", "terusin", "lanjutkan", "teruskan", "gas lanjut"):
            if self.orchestrator and self.orchestrator.task_store.get_resumable_context():
                return ("agent", "lanjut")
            return ("chat", text)

        has_url = bool(
            re.search(
                r"(https?://[^\s]+|(?:[a-z0-9\-]+\.)+(?:com|id|co\.id|org|net|go\.id|ac\.id|sa|io|app|edu|gov))",
                low,
            )
        )
        task_verbs = (
            " lalu ", " terus ", " setelah itu ", " kemudian ", "isi ", "isiin", "klik", "pencet",
            "submit", "verifikasi", "rangkum", "catat", "kumpulkan", "ambil ", "simpan ke", "buatkan laporan",
            "buatkan rekap", "masukkan ", "checkout", "keranjang", "login", "sign in", "daftar ", "booking",
            "pesan ", "tunggu gua login", "first name", "username:", "password:", "kerjakan tugas",
        )
        has_task_verb = any(tv in low for tv in task_verbs)

        # 2. Jika baru saja menekan tombol eksplisit "/buka" atau "🌐 Buka Web"
        if self.chat_modes.get(chat_id) == "open_web":
            self.chat_modes[chat_id] = "auto"
            if has_task_verb:
                return ("agent", text)
            return ("open_web", text)

        # 3. Jelas Tugas Multi-Langkah Browser (0ms — langsung jalan tanpa delay!)
        known_sites = (
            "wikipedia", "classroom", "google drive", "youtube", "github", "konami", "efhub", "efootball",
            "pesdb", "futbin", "siskopatuh", "shopee", "tokopedia", "traveloka", "tiket", "demoqa",
            "saucedemo", "testpages", "toscrape", "kompas", "detik", "cnbc", "elearning", "e-learning",
            "kampus", "portal", "gmail", "instagram", "linkedin",
        )
        mentions_site = has_url or any(ks in low for ks in known_sites) or any(
            w in low for w in ("di web ", "ke web ", "di situs ", "ke situs ", "dari web ", "dari situs ")
        )
        direct_page_actions = (
            "halaman ini", "di web ini", "di layar", "web nya", "webnya", "situsnya",
            "masuk ke web", "ke web nya", "ke webnya", "isi form", "formulir",
        )

        # Deteksi frasa perintah buka website walaupun diawali kata santai ("coba buka efhub bro", "tolong bukain ...", "bro buka ...")
        non_web_buka = ("buka puasa", "buka bersama", "bukber", "buka rekening", "buka usaha", "buka toko", "jam buka")
        open_match = (
            None
            if any(nw in low for nw in non_web_buka) or any(q in low for q in ("cara buka ", "gimana cara buka ", "syarat buka "))
            else re.match(
                r"^(?:halo\s+|eh\s+|bro\s+|bang\s+|tolong\s+|coba\s+|bantu\s+|bisa\s+|gas\s+)*"
                r"(?:buka(?:in|kan)?|masuk(?:\s+ke)?|kunjungi)\s+(?:web\s+|website\s+|situs\s+|link\s+|halaman\s+)?(.+)$",
                text.strip(),
                flags=re.I,
            )
        )

        if (mentions_site and (has_task_verb or any(w in low for w in ("cari ", "cek ", "baca ", "lihat ", "liat ", "rekap")))) or any(
            dp in low for dp in direct_page_actions
        ):
            return ("agent", text)

        if open_match and (has_task_verb or any(w in low for w in (" lalu ", " terus ", " cari ", " cek ", " baca ", " rangkum"))):
            return ("agent", text)

        if low in ("lanjut", "lanjutkan", "teruskan", "/lanjut", "resume", "/resume"):
            if self.orchestrator and (self.orchestrator.history or self.orchestrator.task_store.get_resumable_context()):
                return ("agent", "lanjut")

        if any(low.startswith(p) for p in ("klik ", "pencet ", "isi ", "ketik ", "scroll ", "geser ", "pilih ", "hapus file ")):
            return ("agent", text)

        # 3B. TUGAS FILE SYSTEM / STRUKTUR FOLDER / PYTHON DATA / MULTI-STEP AGENT (Mesin punya akses penuh ke folder, file, & Python!)
        fs_and_agent_markers = (
            "sistem folder", "buat folder", "buatkan folder", "struktur folder", "struktur direktori",
            "direktori", "file system", "filesystem", "├──", "└──", "readme.txt", ".txt", ".csv", ".json",
            "dua sheet", "2 sheet", "sheet 1", "sheet 2", "multi sheet",
            "jalankan python", "pakai python", "script python",
        )
        numbered_steps = len(re.findall(r"(?:^|\n)\s*\d+[\.\)]\s+\S+", text))
        has_agent_spec = (
            any(m in low for m in fs_and_agent_markers)
            or (
                numbered_steps >= 3
                and any(
                    kw in low
                    for kw in (
                        "tugas:", "tugas utama:", "instruksi:", "aturan:", "aturan kerja:", "laporan akhir:",
                        "buat file", "periksa apakah", "verifikasi", "jangan mengklaim",
                    )
                )
            )
        )
        if has_agent_spec:
            return ("agent", text)

        # 4. Minta bukain 1 website/layanan apa saja tanpa tugas lanjutan (contoh: "coba buka efhub bro", "buka youtube.com")
        words = low.split()
        is_finance_word = any(fw in low for fw in ("saham", "harga", "etf", "kurs", "bitcoin", "btc", "kripto", "crypto", "ihsg", "emas"))

        def _clean_site_target(raw_t: str) -> str:
            t = re.sub(
                r"^(?:halo\s+|eh\s+|bro\s+|bang\s+|tolong\s+|coba\s+|bantu\s+|bisa\s+|gas\s+)*"
                r"(?:buka(?:in|kan)?|masuk(?:\s+ke)?|kunjungi)\s*(?:web\s+|website\s+|situs\s+|link\s+|halaman\s+)?",
                "",
                raw_t.strip(),
                flags=re.I,
            ).strip()
            t = re.sub(r"\s+(?:bro|bang|dong|ya|yah|nih|deh|plis|please|sekarang|dulu|aja)+[\?\!\.]*$", "", t, flags=re.I).strip()
            return t

        if not is_finance_word and not has_task_verb:
            if has_url and len(words) <= 5:
                clean_u = _clean_site_target(text)
                return ("open_web", clean_u or text)
            if open_match and len(words) <= 7:
                clean_u = _clean_site_target(text)
                if clean_u and clean_u.lower() not in ("bro", "dong", "ya", "ini", "itu"):
                    return ("open_web", clean_u)

        # 5. Jelas Ngobrol / Harga Saham & Kripto / Soal / Bikin Surat Tanpa Buka Website (0ms!)
        browser_hint_words = (
            "web", "situs", "browser", "link", "url", "akun ", "halaman",
            "buka", "bukain", "masuk", "cariin", "cekin", "liatin", "login",
        )
        obvious_chat = (
            is_finance_word
            or (
                not mentions_site
                and not open_match
                and not has_task_verb
                and not any(w in low for w in browser_hint_words)
            )
        )
        if obvious_chat:
            return ("chat", text)

        # 6. Kalimat Abu-Abu / Bahasa Gaul Bebas -> Tanya AI Classifier Kilat (<0.4 detik)
        cur_u = ""
        try:
            if self.orchestrator.browser.page:
                cur_u = self.orchestrator.browser._display_url(self.orchestrator.browser.page.url)
        except Exception:
            pass
        ai_route = await self.orchestrator.brain.classify_intent(
            text,
            current_url=cur_u,
            recent_chat=self.orchestrator.chat_messages[-4:],
        )
        if ai_route == "open_web":
            clean_u = _clean_site_target(text)
            return ("open_web", clean_u or text)
        return (ai_route, text)

    async def _download_telegram_file(self, file_id: str) -> bytes:
        client = get_shared_http()
        r_meta = await client.get(
            f"https://api.telegram.org/bot{self.token}/getFile",
            params={"file_id": file_id},
            timeout=15.0,
        )
        meta = r_meta.json()
        if not meta.get("ok"):
            raise RuntimeError("Gagal mengambil info file dari Telegram.")
        file_path = meta["result"]["file_path"]
        r_raw = await client.get(f"https://api.telegram.org/file/bot{self.token}/{file_path}", timeout=30.0)
        r_raw.raise_for_status()
        return r_raw.content

    async def _handle_media_upload(self, chat_id: int, msg: Dict[str, Any]) -> None:
        from datetime import datetime as _dt

        caption = (msg.get("caption") or "").strip()
        file_id = ""
        fname = ""
        mime_type = "application/octet-stream"

        if "photo" in msg and msg["photo"]:
            best_photo = msg["photo"][-1]
            file_id = best_photo.get("file_id", "")
            fname = f"foto_{_dt.now().strftime('%H%M%S')}.jpg"
            mime_type = "image/jpeg"
        elif "voice" in msg and msg["voice"]:
            vc = msg["voice"]
            file_id = vc.get("file_id", "")
            fname = f"suara_{_dt.now().strftime('%H%M%S')}.ogg"
            mime_type = vc.get("mime_type") or "audio/ogg"
        elif "audio" in msg and msg["audio"]:
            au = msg["audio"]
            file_id = au.get("file_id", "")
            fname = au.get("file_name") or f"audio_{_dt.now().strftime('%H%M%S')}.mp3"
            mime_type = au.get("mime_type") or "audio/mpeg"
        elif "document" in msg and msg["document"]:
            doc = msg["document"]
            file_id = doc.get("file_id", "")
            fname = doc.get("file_name") or f"dokumen_{_dt.now().strftime('%H%M%S')}"
            mime_type = doc.get("mime_type") or "application/octet-stream"

        if not file_id:
            return

        wait_mid = await self.send_text(chat_id, f"📥 Lagi baca '{fname}' kiriman lu bro...")
        try:
            raw_bytes = await self._download_telegram_file(file_id)
            saved = self.orchestrator.file_manager.save_bytes(fname, raw_bytes)
            saved_name = saved["name"]

            extracted_text = ""
            if not mime_type.startswith("image/"):
                extracted_text = self.orchestrator.file_manager.read_file(saved_name, max_chars=20000)
                if extracted_text.startswith("[File Biner:") or extracted_text.startswith("[Gagal"):
                    extracted_text = ""

            analysis = await self.orchestrator.brain.analyze_media(
                user_prompt=caption,
                filename=saved_name,
                raw_bytes=raw_bytes,
                mime_type=mime_type,
                extracted_text=extracted_text,
            )

            media_ok = bool(getattr(self.orchestrator.brain, "last_chat_ok", True))
            await self.orchestrator._push_chat("user", f"[Kirim {saved_name}] {caption}".strip())
            await self.orchestrator._push_chat("agent", analysis)

            if not media_ok:
                if wait_mid:
                    await self._edit_text(chat_id, wait_mid, f"⚠️ File '{saved_name}' tersimpan di Workspace, namun analisis AI terkendala sementara.")
                await self.send_text(chat_id, analysis, reply_markup=MAIN_MENU_KB)
                return

            # Simpan ke ingatan permanen HANYA jika analisis AI berhasil valid!
            combined_note = f"File: {saved_name}\nHasil Baca:\n{analysis}"
            if extracted_text:
                combined_note += f"\n\nTeks Asli:\n{extracted_text[:4000]}"
            self.orchestrator.persistent_notes["hasil_baca_terakhir"] = combined_note
            self.last_output_text[chat_id] = analysis

            if wait_mid:
                await self._edit_text(chat_id, wait_mid, f"✅ File '{saved_name}' berhasil dibaca & disimpan ke Workspace!")

            cap_low = caption.lower()
            # Deteksi niat eksekusi web yang jauh lebih luas: user biasanya nulis santai,
            # bukan pakai frasa template ("isi ke web"). Kalau tidak begini, bot cuma menganalisis
            # file lalu diam — padahal user maunya langsung dikerjain.
            _EXEC_INTENT = (
                "isiin ke web", "isi ke web", "masukin ke web", "isi form", "buka ", "kerjain di web",
                "isi datanya", "isi data", "masukin data", "inputin", "input ke", "input data",
                "kerjain", "kerjakan", "daftarin", "daftarkan", "bikinin grup", "bikin grup",
                "bikin kepulangan", "buatin grup", "buat grup", "submit", "unggah", "upload",
                "gas isi", "langsung isi", "tolong isi", "sikat",
            )
            # Nama situs/domain juga jadi penanda kuat bahwa user mau eksekusi di situs itu
            _SITE_HINT = (
                "all indonesia", "allindonesia", "imigrasi", "siskopatuh", "evisa", "molina",
                "demoqa", "saucedemo", "shopee", "tokopedia", "traveloka", "wikipedia",
                "classroom", "web", "situs", "form", "formulir", "portal",
            )
            wants_web_exec = any(kw in cap_low for kw in _EXEC_INTENT) or (
                any(kw in cap_low for kw in _SITE_HINT)
                and any(v in cap_low for v in ("bikinin", "bikin", "buatkan", "buat ", "kerjain", "isi", "daftar"))
            )
            if wants_web_exec:
                import time as _t
                self._run_started_at = _t.monotonic()
                self._last_step_num = 1
                self._last_thought = f"Menjalankan instruksi web dari data '{saved_name}'..."
                await self._begin_new_agent_card(
                    chat_id,
                    f"⏳ Lanjut ngerjain ke browser pakai data dari '{saved_name}'...",
                    reply_markup=self._running_inline_kb(),
                )
                await self.orchestrator.start_goal(
                    f"{caption} (Gunakan data hasil baca dari file '{saved_name}' yang sudah ada di catatan memori)."
                )
                self.start_progress_heartbeat()
                return

            kb = {
                "inline_keyboard": [
                    [{"text": "📝 Pakai Data Ini Buat Isi / Kerjain Web", "callback_data": "use_upload_web"}],
                    [
                        {"text": "📘 Word", "callback_data": "exp:docx"},
                        {"text": "📗 Excel", "callback_data": "exp:xlsx"},
                        {"text": "📕 PDF", "callback_data": "exp:pdf"},
                    ],
                ]
            }
            await self.send_text(chat_id, analysis, reply_markup=kb)

        except Exception as exc:
            await self.send_text(chat_id, f"⚠️ Gagal memproses file '{fname}': {exc}", reply_markup=MAIN_MENU_KB)

    async def _send_screen_snapshot(self, chat_id: int) -> None:
        br = self.orchestrator.browser
        # Jika browser sedang tidur hemat RAM setelah tugas selesai, tampilkan tangkapan layar asli terakhir (bukan putih kosong about:blank!)
        if (not br._started or not br.page or br.page.is_closed() or br.page.url in ("", "about:blank")) and br.last_real_frame_b64:
            await self.send_photo_b64(
                chat_id,
                br.last_real_frame_b64,
                f"🖥️ Tangkapan layar terakhir:\n{br.last_real_url or '(halaman terakhir)'}",
                reply_markup=self._live_browser_inline_kb(),
            )
            return

        b64 = await br.refresh_frame()
        if b64:
            cur_url = br._display_url(br.page.url) if br.page else (br.last_real_url or "")
            if cur_url.startswith("chrome-error://"):
                await br.navigate("https://id.wikipedia.org")
                b64 = await br.refresh_frame()
                cur_url = br._display_url(br.page.url) if br.page else ""
            await self.send_photo_b64(
                chat_id,
                b64,
                f"🖥️ Layar browser saat ini:\n{cur_url}",
                reply_markup=self._live_browser_inline_kb(),
            )
        else:
            await self.send_text(
                chat_id,
                "🖥️ Browser saat ini belum membuka website apa pun (masih standby bersih). Ketik aja nama website atau tugas yang mau dikerjain bro!",
                reply_markup=MAIN_MENU_KB,
            )

    async def _send_chat_action(self, chat_id: int, action: str = "typing") -> None:
        if not self.token:
            return
        try:
            await get_shared_http().post(
                f"https://api.telegram.org/bot{self.token}/sendChatAction",
                json={"chat_id": chat_id, "action": action},
                timeout=4.0,
            )
        except Exception:
            pass

    def _running_inline_kb(self) -> Dict[str, Any]:
        rows: List[List[Dict[str, Any]]] = [
            [
                {"text": "📸 Intip Layar", "callback_data": "snap_screen"},
                {"text": "⏹️ Hentikan", "callback_data": "stop_running"},
            ]
        ]
        live_u = self.protected_web_url()
        if live_u.startswith("https://"):
            rows.append([{"text": "🖥️ Tonton Layar Live (CCTV)", "url": live_u}])
        return {"inline_keyboard": rows}

    def _build_progress_card_text(self, header_override: str = "", tick_idx: int = 0) -> str:
        import time as _t
        el_s = max(1, int(_t.monotonic() - self._run_started_at)) if self._run_started_at else 1
        pulse = ("🟢", "⚡")[tick_idx % 2]
        hdr = header_override or f"{pulse} Lagi jalan · {el_s} dtk"

        cur_u = ""
        try:
            if self.orchestrator and self.orchestrator.browser and self.orchestrator.browser.page:
                raw_u = self.orchestrator.browser._display_url(self.orchestrator.browser.page.url)
                if raw_u and raw_u != "about:blank":
                    cur_u = raw_u[:75]
        except Exception:
            pass

        plan = (self.orchestrator.current_plan if self.orchestrator else None) or []
        plan_lines: List[str] = []
        for idx, p in enumerate(plan[:6], 1):
            st = (p.get("status") or "").lower()
            if header_override.startswith("✅"):
                icon = "✅"
            else:
                icon = "✅" if st == "completed" else ("🔄" if st == "in_progress" else "⬜")
            plan_lines.append(f"{icon} {idx}. {(p.get('step') or '')[:62]}")
        plan_block = ("\n\n🧭 Rencana Tahap Kerja:\n" + "\n".join(plan_lines)) if plan_lines else ""

        if header_override.startswith("✅"):
            total_st = len(self.orchestrator.history) if self.orchestrator else self._last_step_num
            pos_line = f"📍 Status Akhir: Seluruh {total_st} langkah selesai dijalankan."
        else:
            act_txt = self._last_thought or (self.orchestrator.live_status if self.orchestrator else "Memproses...")
            step_prefix = f"Langkah {self._last_step_num}: " if self._last_step_num > 0 else ""
            pos_line = f"📍 {step_prefix}{act_txt[:185]}"
        url_line = f"\n🌐 Web: {cur_u}" if cur_u else ""

        # === PILAR 4: INFORMASI YANG BIKIN USER TENANG ===
        # 1) Estimasi sisa waktu — dari rata-rata detik per langkah yang SUDAH terjadi.
        # 2) "Udah dilakuin apa aja" — 3 aksi terakhir, bukan cuma aksi sekarang.
        extra_lines: List[str] = []
        try:
            hist = (self.orchestrator.history if self.orchestrator else None) or []
            done_steps = len(hist)
            if not header_override.startswith("✅") and done_steps >= 2:
                avg = el_s / max(1, done_steps)
                total_plan = max(len(plan), done_steps + 1)
                sisa = max(0, total_plan - done_steps)
                eta_s = int(avg * sisa)
                if eta_s > 0:
                    if eta_s >= 60:
                        eta_txt = f"~{eta_s // 60} mnt {eta_s % 60} dtk"
                    else:
                        eta_txt = f"~{eta_s} dtk"
                    extra_lines.append(
                        f"⏱️ Estimasi sisa: {eta_txt} ({done_steps} langkah selesai, "
                        f"{avg:.1f} dtk/langkah)"
                    )
        except Exception:
            pass

        # Riwayat singkat: apa yang BARU SAJA berhasil dilakukan
        try:
            hist2 = (self.orchestrator.history if self.orchestrator else None) or []
            done_acts: List[str] = []
            for h in reversed(hist2):
                res = str(h.get("result") or "")
                if res.startswith("❌") or res.startswith("⛔") or not res:
                    continue
                act = str(h.get("action_name") or "")
                if act in ("verify_gate", "done", ""):
                    continue
                clean_res = res.replace("✅ ", "").replace("\n", " ")[:58]
                if clean_res and clean_res not in done_acts:
                    done_acts.append(clean_res)
                if len(done_acts) >= 3:
                    break
            if done_acts and not header_override.startswith("✅"):
                extra_lines.append("📌 Baru aja: " + " · ".join(done_acts))
        except Exception:
            pass

        extra_block = ("\n\n" + "\n".join(extra_lines)) if extra_lines else ""
        return f"{hdr}{url_line}\n{pos_line}{extra_block}{plan_block}"

    def start_progress_heartbeat(self) -> None:
        """Detak indikator live setiap 4 detik selama bot bekerja: 'sedang mengetik...' nonstop + stopwatch berjalan!"""
        if self._heartbeat_task and not self._heartbeat_task.done():
            return
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())

    async def _heartbeat_loop(self) -> None:
        tick = 0
        bound_seq = self._active_run_seq
        try:
            while self.orchestrator and self.orchestrator.state == "RUNNING" and self._active_run_seq == bound_seq and bound_seq > 0:
                targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
                for cid in targets:
                    asyncio.create_task(self._send_chat_action(cid, "typing"))
                await asyncio.sleep(4.2)
                if not self.orchestrator or self.orchestrator.state != "RUNNING" or self._active_run_seq != bound_seq:
                    break
                tick += 1
                card_txt = self._build_progress_card_text(tick_idx=tick)
                kb = self._running_inline_kb()
                for cid in targets:
                    mid = self._status_msg_ids.get(cid)
                    if mid and self._status_card_seq.get(cid) == bound_seq and self._last_rendered_card.get(cid) != card_txt:
                        self._last_rendered_card[cid] = card_txt
                        await self._edit_text(cid, mid, card_txt, reply_markup=kb)
        except asyncio.CancelledError:
            pass
        except Exception:
            pass

    async def _finalize_progress_cards(self, header_label: str, clear_after: bool = False) -> None:
        if not self.is_configured or not self.active_chat_ids or self._active_run_seq <= 0:
            return
        expected_seq = self._active_run_seq
        card_txt = self._build_progress_card_text(header_override=header_label)
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        for cid in list(targets):
            mid = self._status_msg_ids.get(cid)
            if mid and self._status_card_seq.get(cid) == expected_seq:
                if self._last_rendered_card.get(cid) != card_txt:
                    self._last_rendered_card[cid] = card_txt
                    await self._edit_text(cid, mid, card_txt, reply_markup={"inline_keyboard": []})
                if clear_after:
                    self._status_msg_ids.pop(cid, None)
                    self._status_card_seq.pop(cid, None)
                    self._last_rendered_card.pop(cid, None)
        if clear_after and self._active_run_seq == expected_seq:
            self._active_run_seq = 0

    async def _stream_reply(
        self,
        chat_id: int,
        full_text: str,
        reply_markup: Optional[Dict[str, Any]] = None,
    ) -> Optional[int]:
        """
        STREAMING ALA AGENT: kirim balasan bertahap (efek ngetik), bukan diem lalu muncul sekaligus.
        - Pecah per potongan ~110 karakter di batas kata
        - Edit pesan yang sama supaya tidak spam chat
        - Kalau gagal di tengah jalan, kirim sisa teksnya secara normal (tidak ada yang hilang)
        """
        if not self.token:
            return None
        clean = redact_secrets(full_text).strip()
        if not clean:
            return None

        # Balasan pendek: langsung sekali kirim, tidak perlu streaming
        if len(clean) <= 220:
            return await self.send_text(chat_id, clean, reply_markup=reply_markup)

        # Potongan bertahap di batas kata
        pieces: List[str] = []
        remaining = clean
        while remaining:
            if len(remaining) <= 110:
                pieces.append(remaining)
                break
            window = remaining[:110]
            cut = max(window.rfind(" "), window.rfind("\n"))
            if cut <= 30:
                cut = 110
            pieces.append(remaining[:cut])
            remaining = remaining[cut:].lstrip()

        # Batasi jumlah edit supaya tidak kena rate-limit Telegram (maks ~10 update)
        total = len(pieces)
        step = max(1, total // 10)
        shown = ""
        mid: Optional[int] = None

        for idx, piece in enumerate(pieces):
            shown = (shown + piece).strip()
            is_last = idx >= total - 1
            if not is_last and idx % step != 0:
                continue
            body = shown if is_last else (shown + " ▌")
            if mid is None:
                mid = await self.send_text(chat_id, body[:3900])
            else:
                await self._edit_text(chat_id, mid, body[:3900], reply_markup=(reply_markup if is_last else None))
            if not is_last:
                await asyncio.sleep(0.28)

        # JAMINAN UTUH: frame terakhir WAJIB berisi teks lengkap (dengan tombol kalau ada).
        if mid is None:
            return await self.send_text(chat_id, clean, reply_markup=reply_markup)
        final_body = clean[:3900]
        if mid and (shown.strip() != clean or reply_markup):
            await self._edit_text(chat_id, mid, final_body, reply_markup=reply_markup)
            # Kalau teks > 3900, sisanya tetap harus terkirim utuh
            if len(clean) > 3900:
                await self.send_text(chat_id, clean[3900:], reply_markup=reply_markup)
        return mid

    async def _edit_text(
        self,
        chat_id: int,
        message_id: int,
        text: str,
        reply_markup: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not self.token:
            return
        safe_txt = redact_secrets(text)[:3900]
        payload: Dict[str, Any] = {"chat_id": chat_id, "message_id": message_id, "text": safe_txt}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        try:
            await get_shared_http().post(
                f"https://api.telegram.org/bot{self.token}/editMessageText",
                json=payload,
                timeout=8.0,
            )
        except Exception:
            pass

    async def _answer_cb(self, cb_id: Optional[str], text: str) -> None:
        if not cb_id or not self.token:
            return
        try:
            await get_shared_http().post(
                f"https://api.telegram.org/bot{self.token}/answerCallbackQuery",
                json={"callback_query_id": cb_id, "text": redact_secrets(text)[:190]},
                timeout=8.0,
            )
        except Exception:
            pass

    @staticmethod
    def _split_for_telegram(text: str, limit: int = 3900) -> List[str]:
        """
        Pecah teks panjang menjadi beberapa bagian <= limit karakter TANPA memotong kata/kalimat di tengah.
        Telegram membatasi 4096 karakter per pesan; kalau dipotong keras, jawaban bot terlihat 'setengah'.
        """
        clean = (text or "").strip()
        if not clean:
            return []
        if len(clean) <= limit:
            return [clean]

        chunks: List[str] = []
        remaining = clean
        while remaining:
            if len(remaining) <= limit:
                chunks.append(remaining)
                break
            window = remaining[:limit]
            # Prioritas 1: potong di akhir paragraf / baris baru
            cut = window.rfind("\n\n")
            if cut < limit * 0.5:
                cut = window.rfind("\n")
            # Prioritas 2: potong di akhir kalimat
            if cut < limit * 0.5:
                cut = max(window.rfind(". "), window.rfind("! "), window.rfind("? "), window.rfind("; "))
                if cut != -1:
                    cut += 1
            # Prioritas 3: potong di spasi terakhir
            if cut < limit * 0.5:
                cut = window.rfind(" ")
            # Prioritas 4 (darurat): potong keras
            if cut <= 0:
                cut = limit
            piece = remaining[:cut].rstrip()
            if piece:
                chunks.append(piece)
            remaining = remaining[cut:].lstrip()
        return chunks

    async def send_text(
        self,
        chat_id: int,
        text: str,
        reply_markup: Optional[Dict[str, Any]] = None,
        *,
        mark_answered: bool = True,
    ) -> Optional[int]:
        if not self.token:
            return None
        chunks = self._split_for_telegram(redact_secrets(text))
        if not chunks:
            chunks = ["(kosong)"]

        # Tandai chat ini SUDAH dibalas (dipakai watchdog anti-bisu).
        # mark_answered=False dipakai pesan "masih mikir" tahap-1: itu BUKAN jawaban,
        # jadi watchdog tahap-2 (45 detik) tetap harus jalan kalau memang belum ada jawaban.
        if mark_answered:
            self._answered_chat[chat_id] = int(self._last_update_id.get(chat_id, 0) or 0)

        first_mid: Optional[int] = None
        for idx, chunk in enumerate(chunks):
            is_last = idx == len(chunks) - 1
            # Tanpa label "(bagian x/y)" — biar terasa natural kayak chat manusia, bukan robot.
            payload: Dict[str, Any] = {"chat_id": chat_id, "text": chunk[:3900]}
            # Tombol keyboard hanya ditempel di bagian terakhir supaya tidak dobel
            if reply_markup and is_last:
                payload["reply_markup"] = reply_markup
            try:
                r = await get_shared_http().post(
                    f"https://api.telegram.org/bot{self.token}/sendMessage",
                    json=payload,
                    timeout=15.0,
                )
                d = r.json()
                if d.get("ok") and first_mid is None:
                    first_mid = d["result"].get("message_id")
            except Exception:
                pass
        return first_mid

    async def notify_step(self, step_num: int, thought: str, plan: Optional[List[Dict[str, Any]]] = None) -> None:
        if not self.is_configured or not self.active_chat_ids or self._active_run_seq <= 0:
            return
        expected_seq = self._active_run_seq
        self._last_step_num = step_num
        self._last_thought = (thought or "").strip()
        card_txt = self._build_progress_card_text(tick_idx=step_num)
        kb = self._running_inline_kb()
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        for cid in targets:
            asyncio.create_task(self._send_chat_action(cid, "typing"))
            mid = self._status_msg_ids.get(cid)
            if mid and self._status_card_seq.get(cid) == expected_seq and self._last_rendered_card.get(cid) != card_txt:
                self._last_rendered_card[cid] = card_txt
                await self._edit_text(cid, mid, card_txt, reply_markup=kb)

    async def send_photo_b64(
        self,
        chat_id: int,
        photo_b64: str,
        caption: str = "",
        reply_markup: Optional[Dict[str, Any]] = None,
    ) -> None:
        if not self.token or not photo_b64:
            return
        raw_bytes = base64.b64decode(photo_b64)
        data: Dict[str, Any] = {"chat_id": str(chat_id), "caption": redact_secrets(caption)[:950]}
        if reply_markup:
            data["reply_markup"] = json.dumps(reply_markup)
        files = {"photo": ("screen.jpg", raw_bytes, "image/jpeg")}
        await get_shared_http().post(f"https://api.telegram.org/bot{self.token}/sendPhoto", data=data, files=files, timeout=18.0)

    async def send_document(self, chat_id: int, filename: str, file_bytes: bytes, caption: str = "") -> None:
        if not self.token:
            return
        data = {"chat_id": str(chat_id), "caption": redact_secrets(caption)[:950]}
        files = {"document": (filename, file_bytes)}
        await get_shared_http().post(f"https://api.telegram.org/bot{self.token}/sendDocument", data=data, files=files, timeout=22.0)

    async def _delete_msg(self, chat_id: int, message_id: int) -> None:
        if not self.token or not message_id:
            return
        try:
            await get_shared_http().post(
                f"https://api.telegram.org/bot{self.token}/deleteMessage",
                json={"chat_id": chat_id, "message_id": message_id},
                timeout=6.0,
            )
        except Exception:
            pass

    async def notify_takeover(self, reason: str, frame_b64: str) -> None:
        if not self.is_configured or not self.active_chat_ids:
            return
        await self._finalize_progress_cards("⏸️ DIJEDA SEBENTAR — Menunggu Login Akun Lu")
        caption = (
            "🔐 Halaman Ini Butuh Login Bro!\n\n"
            "⚡ CARA PALING GAMPANG (Nggak Usah Buka Layar!):\n"
            "Langsung balas aja di chat ini:\n"
            "username_lu | password_lu\n"
            "(kalau di halaman ada CAPTCHA angka/kode, OTOMATIS dibaca & diisi bot!)\n\n"
            "🧹 Tenang: pesan balasan sandi lu bakal OTOMATIS DIHAPUS dalam 1 detik & nggak pernah masuk ke AI!"
        )
        rows: List[List[Dict[str, Any]]] = []
        live_u = self.protected_web_url()
        if live_u.startswith("https://"):
            rows.append([{"text": "📱 Atau Isi Lewat Form HP Simpel", "url": live_u}])
        rows.append([{"text": "✅ Udah Login — Lanjut Kerjain", "callback_data": "resume_login"}])
        markup = {"inline_keyboard": rows}
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        for cid in targets:
            if frame_b64:
                await self.send_photo_b64(cid, frame_b64, caption, markup)
            else:
                await self.send_text(cid, caption, markup)

    async def notify_approval(self, sens_report: Dict[str, Any], frame_b64: str) -> None:
        if not self.is_configured or not self.active_chat_ids:
            return
        await self._finalize_progress_cards("🛡️ MENUNGGU PERSETUJUAN — Butuh Izin Lu")
        caption = (
            f"🛡️ STATUS: MENUNGGU PERSETUJUAN ({sens_report.get('category', 'Tindakan Sensitif')})\n"
            f"Target: [{sens_report.get('target_label', '')}]\n"
            f"{sens_report.get('reason', '')}"
        )
        markup = {
            "inline_keyboard": [
                [
                    {"text": "✅ Setuju, Jalanin", "callback_data": "approve"},
                    {"text": "❌ Tolak / Batal", "callback_data": "reject"},
                ]
            ]
        }
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        for cid in targets:
            if frame_b64:
                await self.send_photo_b64(cid, frame_b64, caption, markup)
            else:
                await self.send_text(cid, caption, markup)

    async def notify_file(self, filename: str, file_bytes: bytes) -> None:
        if not self.is_configured or not self.active_chat_ids:
            return
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        for cid in targets:
            await self.send_document(cid, filename, file_bytes, f"📄 File selesai dibuat: {filename}")

    async def notify_need_human(self, message: str, reason: str = "") -> None:
        """Beri tahu user bahwa bot BERHENTI dengan sengaja dan menunggu manusia.

        Dipakai saat: CAPTCHA/anti-bot muncul, sesi login habis, atau situs minta
        verifikasi manual. Bot TIDAK memaksa (biar IP tidak diblokir permanen),
        lalu menampilkan tombol Lanjut/Stop + foto layar terakhir.
        """
        if not self.is_configured:
            return
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        if not targets:
            return
        clean = redact_secrets(message).replace("**", "").strip()
        alasan = f"\n\n📌 Alasan: {redact_secrets(reason)[:200]}" if reason else ""
        kb = {
            "inline_keyboard": [
                [
                    {"text": "▶️ Lanjut (gua udah beresin di layar)", "callback_data": "resume_login"},
                    {"text": "⏹️ Stop", "callback_data": "stop_running"},
                ],
                [{"text": "🖥️ Lihat Layar Sekarang", "callback_data": "snap_screen"}],
            ]
        }
        for cid in targets:
            try:
                b64 = await self.orchestrator.browser.refresh_frame()
                if b64:
                    await self.send_photo_b64(cid, b64, "🖥️ Layar terakhir sebelum gua berhenti:")
            except Exception:
                pass
            await self.send_text(
                cid,
                f"⏸️ GUA BERHENTI DULU — BUTUH LU\n\n{clean}{alasan}\n\n"
                "Setelah lu selesai di layar browser, tekan tombol di bawah atau balas `lanjut`.",
                reply_markup=kb,
            )

    async def notify_done(
        self,
        summary: str,
        elapsed_sec: Optional[int] = None,
        total_steps: Optional[int] = None,
        proof_frame_b64: str = "",
        final_status: Optional[str] = None,
    ) -> None:
        if not self.is_configured or not self.active_chat_ids:
            return
        import time as _t
        el_s = elapsed_sec or (max(1, int(_t.monotonic() - self._run_started_at)) if self._run_started_at else 1)
        st_cnt = total_steps if total_steps is not None else (len(self.orchestrator.history) if self.orchestrator else 0)
        step_lbl = f" · {st_cnt} langkah" if st_cnt > 0 else ""
        clean = redact_secrets(summary).replace("**", "").strip()

        norm_st = (final_status or "").upper().strip()
        if not norm_st:
            is_fail_guess = clean.startswith("❌") or clean.startswith("⚠️") or clean.startswith("🚫") or "GAGAL Verifikasi" in clean
            norm_st = "GAGAL" if is_fail_guess else "BERHASIL"

        header_map = {
            "BERHASIL": f"✅ STATUS: BERHASIL ({el_s} dtk{step_lbl})!",
            "GAGAL": f"❌ STATUS: GAGAL ({el_s} dtk{step_lbl})",
            "SEBAGIAN BERHASIL": f"⚠️ STATUS: SEBAGIAN BERHASIL ({el_s} dtk{step_lbl})",
            "MENUNGGU PERSETUJUAN": f"🛡️ STATUS: MENUNGGU PERSETUJUAN ({el_s} dtk{step_lbl})",
            "TERHENTI": f"⏹️ STATUS: TERHENTI ({el_s} dtk{step_lbl})",
        }
        await self._finalize_progress_cards(
            header_map.get(norm_st, f"📋 SELESAI ({el_s} dtk{step_lbl})"),
            clear_after=True,
        )
        export_kb = {
            "inline_keyboard": [
                [
                    {"text": "📘 Word (.docx)", "callback_data": "exp:docx"},
                    {"text": "📗 Excel (.xlsx)", "callback_data": "exp:xlsx"},
                    {"text": "📕 PDF (.pdf)", "callback_data": "exp:pdf"},
                ]
            ]
        }
        is_non_success = norm_st != "BERHASIL"
        out_msg = clean if (is_non_success or clean.startswith("✅")) else f"✅ Beres!\n\n{clean}"
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        for cid in targets:
            if not is_non_success:
                self.last_output_text[cid] = clean
            if proof_frame_b64:
                cap_lbl = (
                    "📸 Bukti layar hasil eksekusi akhir:"
                    if norm_st == "BERHASIL"
                    else f"📸 Bukti layar saat status {norm_st}:"
                )
                await self.send_photo_b64(cid, proof_frame_b64, cap_lbl)
            await self.send_text(cid, out_msg, reply_markup=(MAIN_MENU_KB if is_non_success else export_kb))

    async def send_to_all(self, message: str) -> None:
        if not self.is_configured or not self.active_chat_ids:
            return
        targets = {self.owner_id} if self.is_locked and self.owner_id else set(self.active_chat_ids)
        for cid in targets:
            await self.send_text(cid, message, reply_markup=MAIN_MENU_KB)
