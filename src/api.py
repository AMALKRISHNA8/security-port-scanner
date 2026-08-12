from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import List, Optional
import socket
import concurrent.futures
import time
import os
import sys

# Import core security tools from src
sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from scanner import scan_port
from assessment import assess_service
from vulnerability_checker import check_vulnerability, VULNERABILITY_DATABASE
from report_generator import generate_report

app = FastAPI(
    title="Network Security Assessment Tool API",
    version="1.0.0",
    description="REST API for scanning network ports, identifying services, detecting vulnerabilities, and generating reports."
)

# Enable CORS for Next.js frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "Microsoft RPC",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    27017: "MongoDB",
}


def identify_service(port: int) -> str:
    return COMMON_SERVICES.get(port, "Unknown")


class ScanRequest(BaseModel):
    target: str = Field(..., json_schema_extra={"example": "127.0.0.1"})
    start_port: int = Field(1, ge=1, le=65535)
    end_port: int = Field(1024, ge=1, le=65535)
    max_threads: Optional[int] = Field(50, ge=1, le=200)


class VulnerabilityCheckRequest(BaseModel):
    software: str = Field(..., json_schema_extra={"example": "Apache HTTP Server"})
    version: str = Field(..., json_schema_extra={"example": "2.4.49"})


@app.get("/")
def read_root():
    return {
        "status": "online",
        "service": "Network Security Assessment Engine",
        "version": "1.0.0"
    }


def scan_single_port(target: str, port: int):
    if scan_port(target, port):
        service = identify_service(port)
        version = None
        result = assess_service(port=port, service=service, version=version)
        return result
    return None


@app.post("/api/scan")
def run_fast_scan(req: ScanRequest):
    if req.start_port > req.end_port:
        raise HTTPException(status_code=400, detail="start_port cannot be greater than end_port")

    start_time = time.time()
    results = []

    # Parallel scanning for high speed
    ports_to_scan = list(range(req.start_port, req.end_port + 1))
    threads = min(req.max_threads, len(ports_to_scan))

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(scan_single_port, req.target, port): port
            for port in ports_to_scan
        }
        for future in concurrent.futures.as_completed(futures):
            res = future.result()
            if res:
                results.append(res)

    # Sort results by port number
    results.sort(key=lambda x: x["port"])

    # Generate report
    report_path = generate_report(req.target, results)

    duration = round(time.time() - start_time, 2)

    # Summary analytics
    vulnerabilities_count = sum(1 for r in results if r.get("vulnerability"))
    high_risk_count = sum(1 for r in results if r.get("risk") == "HIGH")
    medium_risk_count = sum(1 for r in results if r.get("risk") == "MEDIUM")
    info_count = sum(1 for r in results if r.get("risk") == "INFO")

    return {
        "target": req.target,
        "start_port": req.start_port,
        "end_port": req.end_port,
        "scanned_ports_count": len(ports_to_scan),
        "open_ports_count": len(results),
        "duration_seconds": duration,
        "analytics": {
            "vulnerabilities": vulnerabilities_count,
            "high_risk": high_risk_count,
            "medium_risk": medium_risk_count,
            "info_risk": info_count,
        },
        "results": results,
        "report_path": report_path
    }


@app.post("/api/vulnerability/check")
def check_vuln_endpoint(req: VulnerabilityCheckRequest):
    result = check_vulnerability(req.software, req.version)
    if not result:
        return {
            "found": False,
            "message": "No matching vulnerability found in local advisories database.",
            "software": req.software,
            "version": req.version
        }
    return {
        "found": True,
        "vulnerability": result
    }


@app.get("/api/vulnerabilities/database")
def get_vulnerability_database():
    return VULNERABILITY_DATABASE


@app.get("/api/report")
def get_latest_report():
    report_file = "reports/security_assessment_report.txt"
    if not os.path.exists(report_file):
        raise HTTPException(status_code=404, detail="No report generated yet.")

    with open(report_file, "r", encoding="utf-8") as f:
        content = f.read()

    return {
        "filename": "security_assessment_report.txt",
        "filepath": report_file,
        "content": content
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
