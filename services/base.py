"""Base class for managed services."""

import asyncio
import json
import logging
import os
import re
import signal
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import aiofiles

logger = logging.getLogger("portal.services")

# PII redaction patterns for service logs
_LOG_REDACT_PATTERNS = [
    # IPv4 addresses (preserve port if present)
    (re.compile(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(:\d+)?\b'), r'[IP]\2'),
    # Stream keys (live_xxx, pub_xxx)
    (re.compile(r'(live_|pub_)[A-Za-z0-9_-]{10,}'), r'\1[REDACTED]'),
    # Generic tokens/secrets
    (re.compile(r'(password["\s:=]+)[^\s,}\]"]+', re.IGNORECASE), r'\1[REDACTED]'),
    (re.compile(r'(token["\s:=]+)[A-Za-z0-9_-]{20,}', re.IGNORECASE), r'\1[REDACTED]'),
    (re.compile(r'(secret["\s:=]+)[^\s,}\]"]+', re.IGNORECASE), r'\1[REDACTED]'),
]


def _redact_log_message(message: str) -> str:
    """Redact PII from a service log message."""
    for pattern, replacement in _LOG_REDACT_PATTERNS:
        message = pattern.sub(replacement, message)
    return message


@dataclass
class ServiceInfo:
    """Information about a service type."""
    name: str
    display_name: str
    description: str
    version: str = "1.0.0"
    icon: str = "server"
    default_port: Optional[int] = None
    config_schema: dict = field(default_factory=dict)


class ManagedService(ABC):
    """Base class for managed services.

    A managed service is a server process that Portal starts, stops,
    and monitors. Examples: MediaMTX, TURN server, code-server.
    """

    def __init__(self, service_data: dict):
        """Initialize from database record.

        Args:
            service_data: Dict from unified services table (service_type='managed')
        """
        self.id = service_data['id']
        self.name = service_data['name']
        self.display_name = service_data.get('display_name') or self.name
        self.description = service_data.get('description', '')

        # Parse JSON config
        config_str = service_data.get('config', '{}')
        self.config = json.loads(config_str) if isinstance(config_str, str) else config_str

        self.port = service_data.get('port')
        self.binary_path = service_data.get('binary_path')
        self.config_path = service_data.get('config_path')
        self.working_dir = service_data.get('working_dir')
        self.enabled = bool(service_data.get('enabled', False))

        # Runtime state
        self.process: Optional[asyncio.subprocess.Process] = None
        self.status = service_data.get('status', 'stopped')
        self._log_task: Optional[asyncio.Task] = None
        self._pgid: Optional[int] = None  # process group of the child (it leads its own)
        self._stopping = False  # stop() is running: the reader must not report the exit as a crash
        self._exit_task: Optional[asyncio.Task] = None  # sees the child exit on its own (see _watch_exit)
        self._db = None  # Set by ServiceManager
        self._on_event = None  # Set by ServiceManager: callable(event, data), for alerts

    def _emit_event(self, event: str, data: dict) -> None:
        """Tell the ServiceManager's on_event hook about something. Never raises."""
        hook = self._on_event
        if hook is None:
            return
        try:
            hook(event, data)
        except Exception:
            pass

    @classmethod
    @abstractmethod
    def get_info(cls) -> ServiceInfo:
        """Return service type information."""
        pass

    @property
    @abstractmethod
    def binary_name(self) -> str:
        """Name of the binary executable."""
        pass

    @property
    def default_config(self) -> dict:
        """Default configuration values. Override in subclasses."""
        return {}

    def get_merged_config(self) -> dict:
        """Get config merged with defaults."""
        return {**self.default_config, **self.config}

    @abstractmethod
    async def generate_config_file(self) -> str:
        """Generate configuration file content.

        Returns:
            String content of the config file
        """
        pass

    @abstractmethod
    async def health_check(self) -> bool:
        """Check if the service is healthy.

        Returns:
            True if healthy, False otherwise
        """
        pass

    def validate_config(self, config: dict) -> tuple[bool, str]:
        """Validate configuration.

        Args:
            config: Configuration dict to validate

        Returns:
            Tuple of (is_valid, error_message)
        """
        return True, ""

    def get_command(self) -> list[str]:
        """Get the command to start the service.

        Returns:
            List of command arguments
        """
        binary = self.binary_path or self.binary_name
        if self.config_path:
            return [binary, self.config_path]
        return [binary]

    def get_environment(self) -> dict:
        """Get environment variables for the process.

        Returns:
            Dict of environment variables
        """
        return os.environ.copy()

    async def _write_config_file(self) -> str:
        """Write config file and return path."""
        content = await self.generate_config_file()
        if not self.config_path:
            data_dir = Path(__file__).parent.parent / 'data'
            data_dir.mkdir(mode=0o700, exist_ok=True)
            self.config_path = str(data_dir / f'service_{self.id}.conf')

        async with aiofiles.open(self.config_path, 'w') as f:
            await f.write(content)
        os.chmod(self.config_path, 0o600)

        return self.config_path

    async def start(self) -> tuple[bool, str]:
        """Start the service process.

        Returns:
            Tuple of (success, error_message)
        """
        if self.process and self.process.returncode is None:
            return False, "Service already running"

        try:
            # Write config file
            await self._write_config_file()

            # Get command and environment
            cmd = self.get_command()
            env = self.get_environment()
            cwd = self.working_dir or os.path.dirname(self.config_path or '/tmp')

            await self._log("info", f"Starting service: {' '.join(cmd)}")

            # Start process
            self.process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                cwd=cwd,
                # Its own session and process group: stop() can then end the
                # service together with everything it forked (uWSGI workers)
                # without ever signalling the portal's own group.
                start_new_session=True
            )
            self._pgid = self.process.pid
            self._stopping = False

            self.status = 'running'

            # Update database
            if self._db:
                await self._db.update_service_process_status(self.id, 'running', self.process.pid)

            # Start log reader task
            self._log_task = asyncio.create_task(self._read_process_output())
            self._exit_task = asyncio.create_task(self._watch_exit(self.process))

            await self._log("info", f"Service started with PID {self.process.pid}")
            return True, ""

        except FileNotFoundError:
            error = f"Binary not found: {self.binary_path or self.binary_name}"
            await self._log("error", error)
            self.status = 'error'
            if self._db:
                await self._db.update_service_process_status(self.id, 'error', error_message=error)
            return False, error

        except Exception as e:
            error = f"Failed to start: {str(e)}"
            await self._log("error", error)
            self.status = 'error'
            if self._db:
                await self._db.update_service_process_status(self.id, 'error', error_message=error)
            return False, error

    # Seconds to wait for the child to be gone after SIGKILL before giving up.
    KILL_WAIT_SECONDS = 5.0
    # Seconds the log reader gets to drain the pipes once the group is dead.
    LOG_DRAIN_SECONDS = 2.0

    def _kill_group(self, sig: int) -> bool:
        """Send a signal to the child's whole process group.

        Returns True when a group was signalled, False when none is left (or
        when the group is not one of ours: it never signals the portal's own
        group).
        """
        pgid = self._pgid
        if not pgid or pgid <= 1 or pgid == os.getpgrp():
            return False
        try:
            os.killpg(pgid, sig)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return False

    async def _wait_exit(self, timeout: float) -> bool:
        """Wait until the child has exited, at most ``timeout`` seconds.

        Polls the return code instead of using ``Process.wait()``: that one
        does not return before the stdout/stderr pipes are closed, and a
        worker the child left behind keeps them open.
        """
        proc = self.process
        if proc is None:
            return True
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, timeout)
        while proc.returncode is None:
            if loop.time() >= deadline:
                return False
            await asyncio.sleep(0.05)
        return True

    def _reap_group(self) -> bool:
        """The child has exited without a stop(): kill what it left in its group, then forget the group.

        Done at the moment the exit is seen: the leader has only just gone, so while any member of its
        group exists the group id cannot belong to an unrelated process, and with no member left
        killpg finds nothing.  Afterwards ``_pgid`` is None, so nothing signals that number again.
        """
        found = self._kill_group(signal.SIGKILL)
        self._pgid = None
        if found:
            note = "Service exited by itself and left processes in its group, sent them SIGKILL"
            logger.warning(f"Service {self.name}: {note}")
        return found

    async def _watch_exit(self, proc) -> None:
        """Notice a child that exits on its own (crash) within half a second and reap its group.

        The log reader cannot do it alone: it only ends when every holder of the pipes is gone, which
        a hung worker prevents.  A stop() in progress does its own reaping.
        """
        while proc.returncode is None:
            await asyncio.sleep(0.5)
        if proc is self.process and not self._stopping:
            self._reap_group()

    def _cancel_exit_task(self) -> None:
        task, self._exit_task = self._exit_task, None
        if task is not None and task is not asyncio.current_task() and not task.done():
            task.cancel()

    def kill_now(self) -> None:
        """Last resort for portal shutdown: SIGKILL the whole group, no waiting."""
        self._stopping = True
        self._cancel_exit_task()
        if not self._kill_group(signal.SIGKILL) and self.process and self.process.returncode is None:
            try:
                self.process.kill()
            except ProcessLookupError:
                pass

    async def stop(self, timeout: float = 10.0) -> tuple[bool, str]:
        """Stop the service process.

        SIGTERM goes to the child; if it is still running after ``timeout``
        seconds, SIGKILL goes to its whole process group.  Whatever the child
        left behind in the group is killed too, also when the child itself
        exited on SIGTERM.  Every wait is bounded.

        Args:
            timeout: Seconds to wait for graceful shutdown

        Returns:
            Tuple of (success, error_message)
        """
        if not self.process:
            self.status = 'stopped'
            if self._db:
                await self._db.update_service_process_status(self.id, 'stopped')
            return True, ""

        try:
            await self._log("info", "Stopping service...")
            self._stopping = True
            self._cancel_exit_task()
            # A group is signalled only while it can still be tied to our child: one that had
            # exited before this call has no claim on its group id any more (it may be reused).
            was_alive = self.process.returncode is None
            if not was_alive:
                self._pgid = None

            # Try graceful termination first
            if was_alive:
                try:
                    self.process.terminate()
                except ProcessLookupError:
                    pass

            escalated = False
            if was_alive and not await self._wait_exit(timeout):
                escalated = True
                note = (f"Still running {timeout:g} s after SIGTERM, sending SIGKILL "
                        f"to process group {self._pgid}")
                logger.warning(f"Service {self.name}: {note}")
                await self._log("warn", note)
                if not self._kill_group(signal.SIGKILL):
                    try:
                        self.process.kill()
                    except ProcessLookupError:
                        pass
                if not await self._wait_exit(self.KILL_WAIT_SECONDS):
                    error = (f"Process {self.process.pid} did not exit "
                             f"{self.KILL_WAIT_SECONDS:g} s after SIGKILL")
                    logger.error(f"Service {self.name}: {error}")
                    await self._log("error", error)
                    return False, error
            elif was_alive and self._kill_group(signal.SIGKILL):
                # The child exited but left processes in its group (a hung
                # worker); they hold the pipes and would outlive the service.
                note = (f"Service exited but left processes in group {self._pgid}, "
                        "sent them SIGKILL")
                logger.warning(f"Service {self.name}: {note}")
                await self._log("warn", note)

            # Let the log reader take the last lines now that the pipes close
            if self._log_task:
                await asyncio.wait({self._log_task}, timeout=self.LOG_DRAIN_SECONDS)
                if not self._log_task.done():
                    self._log_task.cancel()
                self._log_task = None

            self.process = None
            self._pgid = None
            self.status = 'stopped'

            # Update database
            if self._db:
                await self._db.update_service_process_status(self.id, 'stopped')

            # Clean up config file
            if self.config_path and os.path.exists(self.config_path):
                try:
                    os.remove(self.config_path)
                except OSError:
                    pass

            await self._log("info", "Service stopped" + (" (killed)" if escalated else ""))
            return True, ""

        except Exception as e:
            error = f"Failed to stop: {str(e)}"
            await self._log("error", error)
            return False, error

        finally:
            # every way out: a later exit of a process that is still ours is reported again
            self._stopping = False

    async def restart(self) -> tuple[bool, str]:
        """Restart the service.

        Returns:
            Tuple of (success, error_message)
        """
        await self._log("info", "Restarting service...")

        success, error = await self.stop()
        if not success:
            return False, f"Failed to stop: {error}"

        # Brief pause before restart
        await asyncio.sleep(1)

        success, error = await self.start()
        if not success:
            return False, f"Failed to start: {error}"

        if self._db:
            await self._db.increment_service_restart(self.id)

        return True, ""

    async def _read_process_output(self):
        """Read and log process stdout/stderr."""
        if not self.process:
            return

        async def read_stream(stream, level):
            while True:
                line = await stream.readline()
                if not line:
                    break
                text = line.decode('utf-8', errors='replace').rstrip()
                if text:
                    await self._log(level, text)

        try:
            await asyncio.gather(
                read_stream(self.process.stdout, "info"),
                read_stream(self.process.stderr, "error")
            )
        except asyncio.CancelledError:
            pass

        # Process exited (a stop that is under way reports for itself)
        if self.process and self.process.returncode is not None and not self._stopping:
            self._reap_group()
            code = self.process.returncode
            if code != 0:
                await self._log("error", f"Process exited with code {code}")
                self.status = 'error'
                if self._db:
                    await self._db.update_service_process_status(
                        self.id, 'error',
                        error_message=f"Process exited with code {code}"
                    )
            else:
                self.status = 'stopped'
                if self._db:
                    await self._db.update_service_process_status(self.id, 'stopped')

    async def _log(self, level: str, message: str):
        """Log a message for this service (PII redacted)."""
        if self._db:
            await self._db.add_service_log(self.id, _redact_log_message(message), level)

    def get_status(self) -> dict:
        """Get current service status.

        Returns:
            Dict with status information
        """
        return {
            'id': self.id,
            'name': self.name,
            'display_name': self.display_name,
            'description': self.description,
            'status': self.status,
            'pid': self.process.pid if self.process else None,
            'enabled': self.enabled,
            'port': self.port,
        }
        # NOTE: self.config is deliberately NOT included — it can hold generated
        # secrets (e.g. SearXNG's secret_key). The edit form doesn't read it.

    async def cleanup(self):
        """Clean up resources (called on shutdown)."""
        if self.status == 'running':
            await self.stop()

        # Remove config file
        if self.config_path and os.path.exists(self.config_path):
            try:
                os.remove(self.config_path)
            except OSError:
                pass
