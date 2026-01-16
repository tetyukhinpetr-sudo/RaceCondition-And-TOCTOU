import os
import time
from typing import Callable, Dict
from pathlib import Path


class LogWatcher:
    def __init__(self, directory: str, callback: Callable[[str], None]):
        self.directory = Path(directory)
        self.callback = callback
        self.file_positions: Dict[str, int] = {}
        self.poll_interval = 1.0

    def get_log_files(self):
        log_files = []
        if not self.directory.exists():
            return log_files

        for file_path in self.directory.iterdir():
            if file_path.is_file() and file_path.suffix == ".log":
                log_files.append(file_path)

        return log_files

    def read_new_lines(self, filepath: Path):
        filepath_str = str(filepath)

        if filepath_str not in self.file_positions:
            self.file_positions[filepath_str] = 0

        try:
            with open(filepath, "r", encoding="utf-8") as f:
                f.seek(self.file_positions[filepath_str])
                new_lines = f.readlines()
                self.file_positions[filepath_str] = f.tell()
                return new_lines
        except (FileNotFoundError, PermissionError):
            return []

    def watch(self):
        while True:
            log_files = self.get_log_files()

            for log_file in log_files:
                new_lines = self.read_new_lines(log_file)

                if new_lines:
                    self.callback(str(log_file))

            time.sleep(self.poll_interval)
