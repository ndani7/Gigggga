//
//  TCCDumpStore.swift
//  gecko
//
//  Diagnostic dump of the mobile TCC database through the tccd RemoteCall
//  read primitive (the transport the read probe proves). Materializes a
//  byte-exact copy of TCC.db plus its -wal/-shm sidecars inside gecko's
//  Documents, replays the write-ahead log locally, and renders every
//  schema object and every row so the storage format can be assessed on
//  device and offline. Read-only for the live database.
//

import Foundation
import SQLite3

struct TCCDumpOutcome {
    let success: Bool
    let report: String
    let dumpDir: String?
}

enum TCCDumpTool {

    static let dumpDirName = "gecko_tcc_dump"

    private struct SchemaObject {
        let type: String
        let name: String
        let tableName: String
        let sql: String
    }

    private struct Column {
        let name: String
        let declaredType: String
        let notNull: Bool
        let primaryKey: Bool
        let hidden: Bool
    }

    // MARK: - Entry point

    static func run() -> TCCDumpOutcome {
        var lines: [String] = []
        func out(_ text: String) { lines.append(text) }

        var snapshot = rc_tcc_db_snapshot()
        defer { rc_tcc_db_snapshot_free(&snapshot) }

        globallogger.log("[tcc-dump] snapshot status=\(snapshot.status) pid=\(snapshot.target_pid)")

        out("TCC DATABASE DUMP (tccd RemoteCall read primitive)")
        out("status: \(describeStatus(snapshot.status))")
        out("target: pid=\(snapshot.target_pid) uid=\(snapshot.target_uid) proc=0x\(String(snapshot.target_proc, radix: 16))")
        out("files:")
        out("  TCC.db      : \(describeFile(snapshot.db_file_status, snapshot.db_errno, snapshot.db_bytes))")
        out("  TCC.db-wal  : \(describeFile(snapshot.wal_file_status, snapshot.wal_errno, snapshot.wal_bytes))")
        out("  TCC.db-shm  : \(describeFile(snapshot.shm_file_status, snapshot.shm_errno, snapshot.shm_bytes))")
        out("RemoteCall cleanup: \(snapshot.cleanup_rc == 0 ? "PASS" : "FAILED (\(snapshot.cleanup_rc))")")

        guard snapshot.status == Int32(RC_TCC_PROBE_OK) else {
            let detail = "The snapshot did not complete. Persistent trace: Files > On My iPhone > Gecko > gecko_tcc_remote.txt"
            out("")
            out(detail)
            globallogger.log("[tcc-dump] FAIL snapshot incomplete")
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: nil)
        }
        guard snapshot.db_file_status == Int32(RC_TCC_FILE_OK),
              let dbData = snapshot.db_data, snapshot.db_bytes > 0 else {
            let detail = snapshot.db_file_status == Int32(RC_TCC_FILE_ABSENT)
                ? "TCC.db is absent on this device — nothing to dump."
                : "The main database image could not be read from tccd (errno=\(snapshot.db_errno))."
            out("")
            out(detail)
            globallogger.log("[tcc-dump] FAIL main image unusable status=\(snapshot.db_file_status)")
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: nil)
        }

        // --- Materialize the raw copy inside gecko's own container ---
        let fm = FileManager.default
        guard let documents = fm.urls(for: .documentDirectory, in: .userDomainMask).first else {
            out("")
            out("Documents directory is unavailable.")
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: nil)
        }
        let dir = documents.appendingPathComponent(dumpDirName)
        try? fm.removeItem(atPath: dir.path)
        do {
            try fm.createDirectory(atPath: dir.path, withIntermediateDirectories: true)
        } catch {
            out("")
            out("Could not create the dump directory: \(error.localizedDescription)")
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: nil)
        }

        func writeCopy(_ data: Data?, _ name: String) -> Bool {
            guard let data, !data.isEmpty else { return true }
            do {
                try data.write(to: dir.appendingPathComponent(name), options: .atomic)
                return true
            } catch {
                out("  write \(name): FAILED (\(error.localizedDescription))")
                return false
            }
        }

        let mainData = Data(bytes: dbData, count: Int(snapshot.db_bytes))
        let walData: Data?
        if snapshot.wal_file_status == Int32(RC_TCC_FILE_OK),
           snapshot.wal_bytes > 0, let walPointer = snapshot.wal_data {
            walData = Data(bytes: walPointer, count: Int(snapshot.wal_bytes))
        } else {
            walData = nil
        }
        let shmData: Data?
        if snapshot.shm_file_status == Int32(RC_TCC_FILE_OK),
           snapshot.shm_bytes > 0, let shmPointer = snapshot.shm_data {
            shmData = Data(bytes: shmPointer, count: Int(snapshot.shm_bytes))
        } else {
            shmData = nil
        }
        let mainOK = writeCopy(mainData, "TCC.db")
        let walOK = writeCopy(walData, "TCC.db-wal")
        let shmOK = writeCopy(shmData, "TCC.db-shm")
        guard mainOK else {
            out("")
            out("The main database image could not be written locally.")
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: dir.path)
        }
        if !walOK {
            out("  note: TCC.db-wal could not be written locally; recent uncommitted grants may be missing from this dump")
        }
        if !shmOK {
            out("  note: TCC.db-shm could not be written locally; SQLite will rebuild it from db+wal")
        }
        if snapshot.wal_file_status == Int32(RC_TCC_FILE_FAILED) {
            out("  note: TCC.db-wal could not be read (errno=\(snapshot.wal_errno)); recent uncommitted grants may be missing from this dump")
        }
        if snapshot.shm_file_status == Int32(RC_TCC_FILE_FAILED) {
            out("  note: TCC.db-shm could not be read (errno=\(snapshot.shm_errno)); SQLite will rebuild it from db+wal")
        }

        let mainPath = dir.appendingPathComponent("TCC.db").path
        var db: OpaquePointer?
        guard sqlite3_open_v2(mainPath, &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX, nil) == SQLITE_OK, let db else {
            out("")
            out("The local copy could not be opened with SQLite.")
            if db != nil { sqlite3_close_v2(db) }
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: dir.path)
        }
        defer { sqlite3_close_v2(db) }
        sqlite3_busy_timeout(db, 8000)

        let checkpointOK = sqlite3_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)", nil, nil, nil) == SQLITE_OK
        out("wal checkpoint (local copy): \(checkpointOK ? "PASS" : "FAILED — copied WAL pair may be torn; raw files kept for offline analysis")")
        let integrityOK = quickCheck(db)
        out("integrity quick_check: \(integrityOK ? "PASS" : "FAILED — raw files kept for offline analysis")")
        guard integrityOK else {
            out("")
            out("Dump directory (raw copy): Files > On My iPhone > Gecko > \(dumpDirName)")
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: dir.path)
        }

        var schema: [SchemaObject] = []
        var tables: [(name: String, columns: [Column], rows: [[String]], hasRowID: Bool)] = []
        var jsonTables: [[String: Any]] = []
        var parseFailed = false

        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(
            db,
            "SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY rowid",
            -1, &stmt, nil) == SQLITE_OK, let stmt else {
            out("schema read: FAILED — \(errText(db))")
            out("Dump directory (raw copy): Files > On My iPhone > Gecko > \(dumpDirName)")
            return TCCDumpOutcome(success: false, report: lines.joined(separator: "\n"), dumpDir: dir.path)
        }
        var schemaStepRC = SQLITE_OK
        while true {
            schemaStepRC = sqlite3_step(stmt)
            if schemaStepRC != SQLITE_ROW { break }
            let type = columnText(stmt, 0) ?? ""
            let name = columnText(stmt, 1) ?? ""
            let tableName = columnText(stmt, 2) ?? ""
            let sql = columnText(stmt, 3) ?? ""
            schema.append(SchemaObject(type: type, name: name, tableName: tableName, sql: sql))
        }
        sqlite3_finalize(stmt)
        if schemaStepRC != SQLITE_DONE {
            parseFailed = true
            out("schema read: FAILED mid-scan — \(errText(db))")
        }

        for object in schema where object.type == "table" {
            let isWithoutRowID = object.sql.range(of: "WITHOUT\\s+ROWID", options: [.regularExpression, .caseInsensitive]) != nil
            let hasRowID = !isWithoutRowID
            let columns = readColumns(db, table: object.name)
            if columns == nil { parseFailed = true }
            let visibleColumns = (columns ?? []).filter { !$0.hidden }
            let rows = readRows(db, table: object.name, includeRowID: hasRowID)
            if rows == nil { parseFailed = true }
            tables.append((name: object.name, columns: visibleColumns, rows: rows ?? [], hasRowID: hasRowID))
            var jsonRows: [[String: Any]] = []
            if let rows {
                let valueOffset = hasRowID ? 1 : 0
                for row in rows {
                    var entry: [String: Any] = [:]
                    if hasRowID, !row.isEmpty {
                        entry["rowid"] = row[0]
                    }
                    for (index, column) in visibleColumns.enumerated() {
                        let cellIndex = index + valueOffset
                        guard cellIndex < row.count else {
                            parseFailed = true
                            break
                        }
                        entry[column.name] = jsonValue(row[cellIndex])
                    }
                    jsonRows.append(entry)
                }
            }
            jsonTables.append([
                "name": object.name,
                "columns": visibleColumns.map { ["name": $0.name, "type": $0.declaredType] },
                "rows": jsonRows,
            ])
        }

        out("")
        out("SCHEMA (\(schema.count) object(s))")
        for object in schema {
            let sql = object.sql.isEmpty ? "(no SQL recorded)" : object.sql
            out("  [\(object.type)] \(object.name)")
            out("      \(sql.replacingOccurrences(of: "\n", with: "\n      "))")
        }
        out("")
        out("TABLES")
        var totalRows = 0
        for table in tables {
            out("  \(table.name): \(table.rows.count) row(s)")
            totalRows += table.rows.count
        }
        out("  total: \(totalRows) row(s)")
        for table in tables {
            out("")
            out("TABLE \(table.name) — \(table.rows.count) row(s)")
            let header = table.columns.map { renderColumn($0) }.joined(separator: " | ")
            out(table.hasRowID ? "  rowid | \(header)" : "  \(header)")
            for row in table.rows {
                out("  " + row.map { renderValue($0) }.joined(separator: " | "))
            }
        }
        out("")
        out(parseFailed ? "PARSE: FAILED for at least one table — see raw copy" : "PARSE: PASS")

        let jsonObject: [String: Any] = [
            "schema": schema.map { ["type": $0.type, "name": $0.name, "tbl_name": $0.tableName, "sql": $0.sql] },
            "tables": jsonTables,
        ]
        let jsonOK = writeAtomically(
            try? JSONSerialization.data(withJSONObject: jsonObject, options: [.prettyPrinted, .sortedKeys]),
            to: dir.appendingPathComponent("tcc_dump.json")
        )
        out("tcc_dump.json: \(jsonOK ? "written" : "FAILED") · tcc_dump.txt: pending write")
        out("Dump directory (share for offline analysis): Files > On My iPhone > Gecko > \(dumpDirName)")
        out("Persistent RemoteCall trace: Files > On My iPhone > Gecko > gecko_tcc_remote.txt")

        let reportText = lines.joined(separator: "\n") + "\n"
        let textOK = writeAtomically(
            reportText.data(using: .utf8),
            to: dir.appendingPathComponent("tcc_dump.txt")
        )
        if !textOK {
            out("tcc_dump.txt: FAILED")
        }
        let finalReport = textOK ? reportText : lines.joined(separator: "\n") + "\n"

        globallogger.log("[tcc-dump] done tables=\(tables.count) rows=\(totalRows) ok=\(!parseFailed && textOK)")
        return TCCDumpOutcome(
            success: !parseFailed,
            report: finalReport,
            dumpDir: dir.path
        )
    }

    private static func writeAtomically(_ data: Data?, to url: URL) -> Bool {
        guard let data else { return false }
        do {
            try data.write(to: url, options: .atomic)
            return true
        } catch {
            return false
        }
    }

    // MARK: - SQLite helpers (local copy only)

    private static func errText(_ db: OpaquePointer?) -> String {
        guard let db, let cString = sqlite3_errmsg(db) else { return "unknown" }
        return String(cString: cString)
    }

    private static func quickCheck(_ db: OpaquePointer?) -> Bool {
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA quick_check", -1, &stmt, nil) == SQLITE_OK, let stmt else {
            return false
        }
        defer { sqlite3_finalize(stmt) }
        var rows = 0
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { return false }
            rows += 1
            guard let text = sqlite3_column_text(stmt, 0),
                  String(cString: text).lowercased() == "ok" else { return false }
        }
        return rows == 1
    }

    private static func columnText(_ stmt: OpaquePointer?, _ index: Int32) -> String? {
        guard let stmt, let cString = sqlite3_column_text(stmt, index) else { return nil }
        return String(cString: cString)
    }

    private static func readColumns(_ db: OpaquePointer?, table: String) -> [Column]? {
        let escaped = table.replacingOccurrences(of: "\"", with: "\"\"")
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "PRAGMA table_xinfo(\"\(escaped)\")", -1, &stmt, nil) == SQLITE_OK,
              let stmt else { return nil }
        defer { sqlite3_finalize(stmt) }
        var columns: [Column] = []
        while sqlite3_step(stmt) == SQLITE_ROW {
            columns.append(Column(
                name: columnText(stmt, 1) ?? "",
                declaredType: columnText(stmt, 2) ?? "",
                notNull: sqlite3_column_int(stmt, 3) != 0,
                primaryKey: sqlite3_column_int(stmt, 5) != 0,
                hidden: sqlite3_column_int(stmt, 6) != 0
            ))
        }
        return columns
    }

    private static func readRows(_ db: OpaquePointer?, table: String, includeRowID: Bool) -> [[String]]? {
        let escaped = table.replacingOccurrences(of: "\"", with: "\"\"")
        let projection = includeRowID ? "rowid, *" : "*"
        var stmt: OpaquePointer?
        guard sqlite3_prepare_v2(db, "SELECT \(projection) FROM \"\(escaped)\"", -1, &stmt, nil) == SQLITE_OK,
              let stmt else { return nil }
        defer { sqlite3_finalize(stmt) }
        let columnCount = sqlite3_column_count(stmt)
        var rows: [[String]] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_DONE { break }
            guard rc == SQLITE_ROW else { return nil }
            var row: [String] = []
            for index in 0..<columnCount {
                switch sqlite3_column_type(stmt, index) {
                case SQLITE_INTEGER:
                    row.append("int:\(sqlite3_column_int64(stmt, index))")
                case SQLITE_FLOAT:
                    row.append("float:\(sqlite3_column_double(stmt, index))")
                case SQLITE_TEXT:
                    let count = Int(sqlite3_column_bytes(stmt, index))
                    if count == 0 {
                        row.append("text:")
                    } else if let bytes = sqlite3_column_text(stmt, index) {
                        row.append("text:" + String(decoding: Data(bytes: bytes, count: count), as: UTF8.self))
                    } else {
                        return nil
                    }
                case SQLITE_BLOB:
                    let count = Int(sqlite3_column_bytes(stmt, index))
                    if count == 0 {
                        row.append("blob:")
                    } else if let bytes = sqlite3_column_blob(stmt, index) {
                        row.append("blob:" + Data(bytes: bytes, count: count).base64EncodedString())
                    } else {
                        return nil
                    }
                case SQLITE_NULL:
                    row.append("null:")
                default:
                    return nil
                }
            }
            rows.append(row)
        }
        return rows
    }

    private static func renderColumn(_ column: Column) -> String {
        var text = "\(column.name) \(column.declaredType)"
        if column.notNull { text += " NOT-NULL" }
        if column.primaryKey { text += " PK" }
        if column.hidden { text += " HIDDEN" }
        return text
    }

    private static func renderValue(_ tagged: String) -> String {
        if tagged == "null:" { return "NULL" }
        if tagged.hasPrefix("int:") { return String(tagged.dropFirst(4)) }
        if tagged.hasPrefix("float:") { return String(tagged.dropFirst(6)) }
        if tagged.hasPrefix("text:") {
            return "\"" + String(tagged.dropFirst(5)).replacingOccurrences(of: "\"", with: "\\\"") + "\""
        }
        if tagged.hasPrefix("blob:") {
            let data = Data(base64Encoded: String(tagged.dropFirst(5))) ?? Data()
            let preview = data.prefix(24).map { String(format: "%02x", $0) }.joined(separator: " ")
            return "X'\(preview)'\(data.count > 24 ? "…(\(data.count) bytes)" : "(\(data.count) bytes)")"
        }
        return "?"
    }

    private static func jsonValue(_ tagged: String) -> Any {
        if tagged == "null:" { return NSNull() }
        if tagged.hasPrefix("int:") { return Int64(tagged.dropFirst(4)) ?? 0 }
        if tagged.hasPrefix("float:") {
            let value = Double(tagged.dropFirst(6)) ?? 0
            return value.isFinite ? value : NSNull()
        }
        if tagged.hasPrefix("text:") { return String(tagged.dropFirst(5)) }
        if tagged.hasPrefix("blob:") {
            return ["$geckoBlobBase64": String(tagged.dropFirst(5))]
        }
        return NSNull()
    }

    // MARK: - Status rendering

    private static func describeStatus(_ status: Int32) -> String {
        switch status {
        case Int32(RC_TCC_PROBE_OK): return "PASS"
        case Int32(RC_TCC_PROBE_PRIMITIVE_UNAVAILABLE): return "FAIL: the kernel primitive was not ready."
        case Int32(RC_TCC_PROBE_TARGET_NOT_FOUND): return "FAIL: no uid 501 tccd instance was found."
        case Int32(RC_TCC_PROBE_TARGET_AMBIGUOUS): return "FAIL: more than one uid 501 tccd instance matched."
        case Int32(RC_TCC_PROBE_SESSION_INIT_FAILED): return "FAIL: the tccd RemoteCall session could not initialize."
        case Int32(RC_TCC_PROBE_IDENTITY_FAILED): return "FAIL: the remote getpid/target identity check failed."
        case Int32(RC_TCC_PROBE_REMOTE_ALLOC_FAILED): return "FAIL: tccd scratch memory could not be allocated."
        case Int32(RC_TCC_PROBE_OPEN_TRANSPORT_FAILED): return "FAIL: RemoteCall did not complete an open call."
        case Int32(RC_TCC_PROBE_OPEN_FAILED): return "FAIL: tccd completed open(), but the file was denied."
        case Int32(RC_TCC_PROBE_READ_TRANSPORT_FAILED): return "FAIL: RemoteCall did not complete a read operation."
        case Int32(RC_TCC_PROBE_READ_FAILED): return "FAIL: a remote read operation failed."
        case Int32(RC_TCC_PROBE_HEADER_MISMATCH): return "FAIL: bytes were read, but they were not a SQLite database."
        case Int32(RC_TCC_PROBE_CLEANUP_FAILED): return "FAIL: the run completed, but RemoteCall teardown did not verify cleanly."
        default: return "FAIL: status \(status)."
        }
    }

    private static func describeFile(_ status: Int32, _ errno: Int32, _ bytes: Int64) -> String {
        switch status {
        case Int32(RC_TCC_FILE_OK): return "OK — \(bytes) byte(s)"
        case Int32(RC_TCC_FILE_ABSENT): return "absent"
        case Int32(RC_TCC_FILE_FAILED): return "FAILED (errno=\(errno))"
        default: return "unknown (\(status))"
        }
    }
}
