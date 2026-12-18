import re
from io import BytesIO
from datetime import datetime
from typing import Dict, List, Any
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
from openpyxl.utils import get_column_letter

def sanitize_sheet_title(name: str) -> str:
    r"""
    Excel sheet names must be <= 31 chars and cannot contain: \ / ? * : [ ]
    """
    cleaned = re.sub(r'[\/\\?*:[\]]', '_', name)
    return cleaned[:31]

def generate_excel_report(scanner_data: Dict[str, Any]) -> BytesIO:
    """
    Generates a beautifully formatted multi-sheet Excel report:
    - Sheet 1: [요약_보고서] Cover & Executive Summary with hyperlink navigation
    - Sheet 2..N: [대역별 상세 시트] Detailed port scan results per CIDR
    """
    wb = openpyxl.Workbook()
    # Remove default sheet
    default_sheet = wb.active

    results_by_subnet = scanner_data.get("results_by_subnet", {})
    subnet_stats = scanner_data.get("subnet_stats", {})
    elapsed_seconds = scanner_data.get("elapsed_seconds", 0)
    open_ports_count = scanner_data.get("open_ports_count", 0)
    alive_hosts_count = scanner_data.get("alive_hosts_count", 0)
    total_tasks = scanner_data.get("total_tasks", 0)

    # Styling Palettes
    navy_dark = "1B365D"
    navy_header = "2C4D75"
    slate_header = "34495E"
    light_blue = "E8EEF5"
    light_gray = "F8F9FA"
    border_gray = "D5D8DC"
    accent_green = "27AE60"
    accent_blue = "2980B9"

    thin_border = Border(
        left=Side(style='thin', color=border_gray),
        right=Side(style='thin', color=border_gray),
        top=Side(style='thin', color=border_gray),
        bottom=Side(style='thin', color=border_gray)
    )

    # -------------------------------------------------------------
    # 1. SUMMARY SHEET (표지 및 요약 보고서)
    # -------------------------------------------------------------
    ws_summary = wb.create_sheet(title="요약_보고서", index=0)
    ws_summary.views.sheetView[0].showGridLines = True

    # Title Banner
    ws_summary.merge_cells("B2:G2")
    ws_summary["B2"] = "네트워크 포트 스캔 종합 점검 보고서"
    ws_summary["B2"].font = Font(name="맑은 고딕", size=16, bold=True, color="FFFFFF")
    ws_summary["B2"].fill = PatternFill(start_color=navy_dark, end_color=navy_dark, fill_type="solid")
    ws_summary["B2"].alignment = Alignment(horizontal="center", vertical="center")
    ws_summary.row_dimensions[2].height = 42

    # Metadata Cards (B4:G6)
    meta_items = [
        ("B4", "C4", "점검 일시", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        ("D4", "E4", "소요 시간", f"{elapsed_seconds:.1f} 초"),
        ("F4", "G4", "점검 대역 수", f"{len(subnet_stats)} 개 대역"),
        ("B6", "C6", "총 대상 IP / 작업", f"{total_tasks:,} 건"),
        ("D6", "E6", "발견된 활성 호스트", f"{alive_hosts_count} 대"),
        ("F6", "G6", "발견된 오픈 포트", f"{open_ports_count} 개")
    ]

    for start_c, end_c, label, val in meta_items:
        ws_summary.merge_cells(f"{start_c}:{end_c}")
        cell = ws_summary[start_c]
        cell.value = f"{label}:  {val}"
        cell.font = Font(name="맑은 고딕", size=10, bold=True, color="1F2937")
        cell.fill = PatternFill(start_color=light_blue, end_color=light_blue, fill_type="solid")
        cell.alignment = Alignment(horizontal="center", vertical="center")
        cell.border = thin_border
    ws_summary.row_dimensions[4].height = 24
    ws_summary.row_dimensions[6].height = 24

    # Section 1: Subnet Summary Table
    ws_summary["B8"] = "1. 점검 대역별 현황 요약"
    ws_summary["B8"].font = Font(name="맑은 고딕", size=12, bold=True, color=navy_dark)

    sub_headers = ["No", "점검 대역 (CIDR)", "할당 IP 수", "활성 호스트", "오픈 포트 수", "상태", "상세 시트 이동"]
    for col_idx, h_text in enumerate(sub_headers, start=2):
        c = ws_summary.cell(row=9, column=col_idx, value=h_text)
        c.font = Font(name="맑은 고딕", size=10, bold=True, color="FFFFFF")
        c.fill = PatternFill(start_color=navy_header, end_color=navy_header, fill_type="solid")
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border = thin_border
    ws_summary.row_dimensions[9].height = 26

    current_row = 10
    sheet_name_map = {}

    for idx, (cidr, stats) in enumerate(subnet_stats.items(), start=1):
        clean_sheet_name = sanitize_sheet_title(cidr)
        sheet_name_map[cidr] = clean_sheet_name

        ws_summary.cell(row=current_row, column=2, value=idx).alignment = Alignment(horizontal="center")
        ws_summary.cell(row=current_row, column=3, value=cidr).alignment = Alignment(horizontal="center")
        ws_summary.cell(row=current_row, column=4, value=stats.get("total_ips", 0)).alignment = Alignment(horizontal="right")
        ws_summary.cell(row=current_row, column=5, value=stats.get("alive_hosts", 0)).alignment = Alignment(horizontal="right")
        
        open_p_cell = ws_summary.cell(row=current_row, column=6, value=stats.get("open_ports", 0))
        open_p_cell.alignment = Alignment(horizontal="right")
        if stats.get("open_ports", 0) > 0:
            open_p_cell.font = Font(name="맑은 고딕", bold=True, color="C0392B")

        status_cell = ws_summary.cell(row=current_row, column=7, value=stats.get("status", "Completed"))
        status_cell.alignment = Alignment(horizontal="center")

        # Hyperlink to the target sheet
        link_cell = ws_summary.cell(row=current_row, column=8, value="[상세 결과 보기]")
        link_cell.hyperlink = f"#'{clean_sheet_name}'!A1"
        link_cell.font = Font(name="맑은 고딕", color=accent_blue, underline="single", bold=True)
        link_cell.alignment = Alignment(horizontal="center")

        # Row borders and zebra fill
        for col_idx in range(2, 9):
            cell = ws_summary.cell(row=current_row, column=col_idx)
            cell.border = thin_border
            if idx % 2 == 0:
                cell.fill = PatternFill(start_color=light_gray, end_color=light_gray, fill_type="solid")

        ws_summary.row_dimensions[current_row].height = 22
        current_row += 1

    # Section 2: Top Discovered Open Ports Breakdown
    port_freq = {}
    for cidr, items in results_by_subnet.items():
        for item in items:
            p = item["port"]
            srv = item.get("service", "") or "미확인(배너없음)"
            key = (p, srv)
            port_freq[key] = port_freq.get(key, 0) + 1

    top_ports_row = current_row + 2
    ws_summary.cell(row=top_ports_row, column=2, value="2. 주요 발견 오픈 포트 TOP 통계").font = Font(
        name="맑은 고딕", size=12, bold=True, color=navy_dark
    )

    port_headers = ["순위", "포트", "서비스", "발견 횟수", "점유율 (%)"]
    p_header_row = top_ports_row + 1
    for col_idx, h_text in enumerate(port_headers, start=2):
        c = ws_summary.cell(row=p_header_row, column=col_idx, value=h_text)
        c.font = Font(name="맑은 고딕", size=10, bold=True, color="FFFFFF")
        c.fill = PatternFill(start_color=slate_header, end_color=slate_header, fill_type="solid")
        c.alignment = Alignment(horizontal="center", vertical="center")
        c.border = thin_border
    ws_summary.row_dimensions[p_header_row].height = 24

    p_data_row = p_header_row + 1
    sorted_ports = sorted(port_freq.items(), key=lambda x: (-x[1], x[0][0], x[0][1]))[:10]

    if sorted_ports and open_ports_count > 0:
        for r_idx, ((port_num, srv_name), count) in enumerate(sorted_ports, start=1):
            ratio = round((count / open_ports_count) * 100, 1)
            ws_summary.cell(row=p_data_row, column=2, value=r_idx).alignment = Alignment(horizontal="center")
            ws_summary.cell(row=p_data_row, column=3, value=port_num).alignment = Alignment(horizontal="center")
            ws_summary.cell(row=p_data_row, column=4, value=srv_name).alignment = Alignment(horizontal="left")
            ws_summary.cell(row=p_data_row, column=5, value=count).alignment = Alignment(horizontal="right")
            ws_summary.cell(row=p_data_row, column=6, value=f"{ratio}%").alignment = Alignment(horizontal="right")

            for col_idx in range(2, 7):
                cell = ws_summary.cell(row=p_data_row, column=col_idx)
                cell.border = thin_border
                if r_idx % 2 == 0:
                    cell.fill = PatternFill(start_color=light_gray, end_color=light_gray, fill_type="solid")

            ws_summary.row_dimensions[p_data_row].height = 20
            p_data_row += 1
    else:
        ws_summary.merge_cells(f"B{p_data_row}:F{p_data_row}")
        empty_cell = ws_summary[f"B{p_data_row}"]
        empty_cell.value = "발견된 오픈 포트가 없습니다."
        empty_cell.alignment = Alignment(horizontal="center")
        empty_cell.font = Font(name="맑은 고딕", color="7F8C8D")
        for col_idx in range(2, 7):
            ws_summary.cell(row=p_data_row, column=col_idx).border = thin_border
        p_data_row += 1

    # Auto-adjust column widths for summary sheet
    for col in ws_summary.columns:
        col_letter = get_column_letter(col[0].column)
        if col_letter == 'A':
            ws_summary.column_dimensions[col_letter].width = 4
        elif col_letter in ['B', 'C', 'D', 'E', 'F', 'G', 'H']:
            ws_summary.column_dimensions[col_letter].width = 22

    # -------------------------------------------------------------
    # 2. INDIVIDUAL SUBNET SHEETS (대역별 상세 시트)
    # -------------------------------------------------------------
    for cidr, items in results_by_subnet.items():
        sheet_title = sheet_name_map.get(cidr, sanitize_sheet_title(cidr))
        ws = wb.create_sheet(title=sheet_title)
        ws.views.sheetView[0].showGridLines = True

        # Back to Summary button / Title
        ws.merge_cells("A1:C1")
        back_cell = ws["A1"]
        back_cell.value = "[요약_보고서로 돌아가기]"
        back_cell.hyperlink = "#'요약_보고서'!B2"
        back_cell.font = Font(name="맑은 고딕", color=accent_blue, bold=True, underline="single")
        back_cell.alignment = Alignment(horizontal="left", vertical="center")

        # Subnet Title Banner
        ws.merge_cells("A2:I2")
        title_cell = ws["A2"]
        title_cell.value = f"점검 대역: {cidr} (발견된 오픈 포트: {len(items)}건)"
        title_cell.font = Font(name="맑은 고딕", size=13, bold=True, color="FFFFFF")
        title_cell.fill = PatternFill(start_color=navy_header, end_color=navy_header, fill_type="solid")
        title_cell.alignment = Alignment(horizontal="left", vertical="center")
        ws.row_dimensions[2].height = 32

        # Data Table Headers
        table_headers = [
            "No", "IP 주소", "호스트명", "포트", "프로토콜", "상태", "서비스명", "배너 / 응답 상세", "응답 지연(RTT)", "점검 일시"
        ]
        ws.row_dimensions[4].height = 26
        for col_idx, h_text in enumerate(table_headers, start=1):
            c = ws.cell(row=4, column=col_idx, value=h_text)
            c.font = Font(name="맑은 고딕", size=10, bold=True, color="FFFFFF")
            c.fill = PatternFill(start_color=slate_header, end_color=slate_header, fill_type="solid")
            c.alignment = Alignment(horizontal="center", vertical="center")
            c.border = thin_border

        # Populate rows
        if items:
            for r_idx, item in enumerate(items, start=1):
                row_num = 4 + r_idx
                ws.cell(row=row_num, column=1, value=r_idx).alignment = Alignment(horizontal="center")
                ws.cell(row=row_num, column=2, value=item.get("ip", "")).alignment = Alignment(horizontal="center")
                ws.cell(row=row_num, column=3, value=item.get("hostname", "-")).alignment = Alignment(horizontal="center")
                ws.cell(row=row_num, column=4, value=item.get("port", 0)).alignment = Alignment(horizontal="center")
                ws.cell(row=row_num, column=5, value=item.get("protocol", "TCP")).alignment = Alignment(horizontal="center")
                
                state_c = ws.cell(row=row_num, column=6, value=item.get("state", "Open"))
                state_c.alignment = Alignment(horizontal="center")
                state_c.font = Font(name="맑은 고딕", bold=True, color=accent_green)

                ws.cell(row=row_num, column=7, value=item.get("service", "")).alignment = Alignment(horizontal="center")
                ws.cell(row=row_num, column=8, value=item.get("banner", "")).alignment = Alignment(horizontal="left")
                ws.cell(row=row_num, column=9, value=f"{item.get('rtt_ms', 0)} ms").alignment = Alignment(horizontal="right")
                ws.cell(row=row_num, column=10, value=item.get("timestamp", "")).alignment = Alignment(horizontal="center")

                for c_idx in range(1, 11):
                    cell = ws.cell(row=row_num, column=c_idx)
                    cell.border = thin_border
                    if r_idx % 2 == 0:
                        cell.fill = PatternFill(start_color=light_gray, end_color=light_gray, fill_type="solid")

                ws.row_dimensions[row_num].height = 20

            # Enable AutoFilter on table
            ws.auto_filter.ref = f"A4:J{4 + len(items)}"
        else:
            # No open ports found in this subnet
            ws.merge_cells("A5:J5")
            empty_c = ws["A5"]
            empty_c.value = "해당 대역에서 발견된 열린 포트가 없습니다."
            empty_c.alignment = Alignment(horizontal="center")
            empty_c.font = Font(name="맑은 고딕", color="7F8C8D")
            for c_idx in range(1, 11):
                ws.cell(row=5, column=c_idx).border = thin_border
            ws.row_dimensions[5].height = 24

        # Auto-adjust column widths
        col_widths = {
            1: 8,    # No
            2: 18,   # IP
            3: 20,   # Hostname
            4: 10,   # Port
            5: 12,   # Protocol
            6: 12,   # State
            7: 18,   # Service
            8: 40,   # Banner
            9: 16,   # RTT
            10: 22   # Timestamp
        }
        for col_idx, width in col_widths.items():
            col_letter = get_column_letter(col_idx)
            ws.column_dimensions[col_letter].width = width

    # Remove the blank initial sheet
    if default_sheet in wb.worksheets:
        wb.remove(default_sheet)

    # Save to memory stream
    output_stream = BytesIO()
    wb.save(output_stream)
    output_stream.seek(0)
    return output_stream
