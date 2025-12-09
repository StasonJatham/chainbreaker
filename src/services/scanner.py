"""
YARA-based malware scanning service.
"""
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from src.core.config import settings
from src.core.logging import get_logger
from src.models.scan import ScanMatch, ScanResult, ScanSeverity

logger = get_logger(__name__)

# Try to import YARA
try:
    import yara
    
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    logger.warning(
        "yara-python not available. Install with: pip install yara-python"
    )


class YaraScanner:
    """YARA-based malware scanner for downloaded packages."""
    
    def __init__(
        self,
        rules_dir: Optional[Path] = None,
        max_file_size_mb: int = 10,
    ) -> None:
        """
        Initialize the YARA scanner.
        
        Args:
            rules_dir: Directory containing YARA rule files (.yar)
            max_file_size_mb: Maximum file size to scan in MB
        """
        if not YARA_AVAILABLE:
            raise ImportError(
                "yara-python is not installed. "
                "Install with: pip install yara-python"
            )
        
        self.rules_dir = rules_dir or settings.yara_rules_dir
        self.max_file_size = max_file_size_mb * 1024 * 1024
        self.rules: Optional[yara.Rules] = None
        self.scan_results: Dict[str, ScanResult] = {}
        
        # Compile rules
        self.reload_rules()
    
    def reload_rules(self) -> None:
        """Load and compile YARA rules from directory."""
        if not YARA_AVAILABLE:
            return
        
        rule_files = {}
        
        # Load custom rules from directory
        if self.rules_dir.exists():
            for rule_file in self.rules_dir.glob("*.yar"):
                namespace = rule_file.stem
                rule_files[namespace] = str(rule_file)
                logger.info(f"Loading YARA rules from {rule_file}")
        
        # Add default rules if no custom rules found
        if not rule_files:
            logger.info("No custom YARA rules found, using defaults")
            rule_files = self._get_default_rules()
        
        try:
            self.rules = yara.compile(filepaths=rule_files)
            logger.info(
                f"Compiled {len(rule_files)} YARA rule namespace(s)"
            )
        except Exception as e:
            logger.error(f"Failed to compile YARA rules: {e}")
            # Fall back to default rules
            rule_files = self._get_default_rules()
            self.rules = yara.compile(filepaths=rule_files)
    
    def _get_default_rules(self) -> Dict[str, str]:
        """Get default YARA rules as temp files."""
        import tempfile
        
        default_rules = {
            "malware_indicators": '''
                rule obfuscated_code {
                    meta:
                        description = "Detects heavily obfuscated code"
                        severity = "HIGH"
                    strings:
                        $s1 = /eval\\s*\\(/ nocase
                        $s2 = /Function\\s*\\(/ nocase
                        $s3 = "atob(" nocase
                        $s4 = "btoa(" nocase
                    condition:
                        2 of them
                }
                
                rule crypto_miner {
                    meta:
                        description = "Detects cryptocurrency mining code"
                        severity = "CRITICAL"
                    strings:
                        $s1 = "coinhive" nocase
                        $s2 = "cryptonight" nocase
                        $s3 = "stratum+tcp" nocase
                        $s4 = "xmrig" nocase
                    condition:
                        any of them
                }
                
                rule backdoor_indicators {
                    meta:
                        description = "Detects potential backdoor code"
                        severity = "CRITICAL"
                    strings:
                        $s1 = "exec(" nocase
                        $s2 = "shell_exec" nocase
                        $s3 = "/bin/sh" nocase
                        $s4 = "cmd.exe" nocase
                    condition:
                        2 of them
                }
            ''',
            "data_exfiltration": '''
                rule env_exfiltration {
                    meta:
                        description = "Detects environment variable exfiltration"
                        severity = "HIGH"
                    strings:
                        $env = "process.env" nocase
                        $http1 = "http.request" nocase
                        $http2 = "fetch(" nocase
                        $http3 = "XMLHttpRequest" nocase
                    condition:
                        $env and any of ($http*)
                }
            ''',
        }
        
        temp_files = {}
        for namespace, content in default_rules.items():
            with tempfile.NamedTemporaryFile(
                mode='w', suffix='.yar', delete=False
            ) as f:
                f.write(content)
                temp_files[namespace] = f.name
        
        return temp_files
    
    async def scan_file(
        self, file_path: Path, scan_id: str
    ) -> ScanResult:
        """
        Scan a single file with YARA rules.
        
        Args:
            file_path: Path to file to scan
            scan_id: Unique identifier for this scan
            
        Returns:
            ScanResult with match details
        """
        if not YARA_AVAILABLE or not self.rules:
            return ScanResult(
                scan_id=scan_id,
                file_path=str(file_path),
                is_clean=True,
                matches=[],
                scanned_at=datetime.utcnow(),
                error="YARA not available",
            )
        
        # Check file size
        if file_path.stat().st_size > self.max_file_size:
            return ScanResult(
                scan_id=scan_id,
                file_path=str(file_path),
                is_clean=True,
                matches=[],
                scanned_at=datetime.utcnow(),
                error=f"File too large (max {self.max_file_size / 1024 / 1024}MB)",
            )
        
        try:
            matches = self.rules.match(str(file_path))
            scan_matches = []
            
            for match in matches:
                # Extract severity from rule meta
                severity_str = match.meta.get("severity", "MEDIUM")
                try:
                    severity = ScanSeverity[severity_str]
                except KeyError:
                    severity = ScanSeverity.MEDIUM
                
                scan_match = ScanMatch(
                    rule_name=match.rule,
                    namespace=match.namespace,
                    tags=list(match.tags),
                    severity=severity,
                    meta=dict(match.meta),
                    strings=[
                        {
                            "offset": s[0],
                            "identifier": s[1],
                            "data": s[2].decode('utf-8', errors='replace')[:100],
                        }
                        for s in match.strings[:5]  # Limit to first 5 matches
                    ],
                )
                scan_matches.append(scan_match)
            
            result = ScanResult(
                scan_id=scan_id,
                file_path=str(file_path),
                is_clean=len(scan_matches) == 0,
                matches=scan_matches,
                scanned_at=datetime.utcnow(),
            )
            
            # Store result
            self.scan_results[scan_id] = result
            
            if not result.is_clean:
                logger.warning(
                    f"Scan {scan_id}: Found {len(scan_matches)} YARA matches "
                    f"in {file_path.name} (max severity: {result.max_severity})"
                )
            else:
                logger.info(f"Scan {scan_id}: File {file_path.name} is clean")
            
            return result
            
        except Exception as e:
            logger.error(f"Scan error for {file_path}: {e}")
            return ScanResult(
                scan_id=scan_id,
                file_path=str(file_path),
                is_clean=True,
                matches=[],
                scanned_at=datetime.utcnow(),
                error=str(e),
            )
    
    async def scan_directory(
        self, directory: Path, scan_id: str
    ) -> ScanResult:
        """
        Scan all files in a directory recursively.
        
        Args:
            directory: Directory to scan
            scan_id: Unique identifier for this scan
            
        Returns:
            Aggregated ScanResult
        """
        all_matches: List[ScanMatch] = []
        scanned_files = 0
        errors: List[str] = []
        
        for file_path in directory.rglob("*"):
            if not file_path.is_file():
                continue
            
            if file_path.stat().st_size > self.max_file_size:
                continue
            
            scanned_files += 1
            result = await self.scan_file(file_path, f"{scan_id}_{scanned_files}")
            
            if result.error:
                errors.append(f"{file_path.name}: {result.error}")
            
            all_matches.extend(result.matches)
        
        aggregated_result = ScanResult(
            scan_id=scan_id,
            file_path=str(directory),
            is_clean=len(all_matches) == 0,
            matches=all_matches,
            scanned_at=datetime.utcnow(),
            metadata={
                "scanned_files": scanned_files,
                "total_matches": len(all_matches),
            },
            error="; ".join(errors) if errors else None,
        )
        
        # Store result
        self.scan_results[scan_id] = aggregated_result
        
        return aggregated_result
    
    def get_scan_result(self, scan_id: str) -> Optional[ScanResult]:
        """Get scan result by ID."""
        return self.scan_results.get(scan_id)
    
    def get_recent_scans(self, limit: int = 50) -> List[ScanResult]:
        """Get recent scan results."""
        sorted_results = sorted(
            self.scan_results.values(),
            key=lambda r: r.scanned_at,
            reverse=True,
        )
        return sorted_results[:limit]
