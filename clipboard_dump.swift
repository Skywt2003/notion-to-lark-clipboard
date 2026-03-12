import Foundation
import AppKit

struct Args {
    var outDir: String?
}

func parseArgs() -> Args {
    var args = Args(outDir: nil)
    var i = 1
    let argv = CommandLine.arguments
    while i < argv.count {
        let a = argv[i]
        if a == "--out", i + 1 < argv.count {
            args.outDir = argv[i + 1]
            i += 2
            continue
        }
        i += 1
    }
    return args
}

func timestampString() -> String {
    let df = DateFormatter()
    df.locale = Locale(identifier: "en_US_POSIX")
    df.timeZone = TimeZone.current
    df.dateFormat = "yyyyMMdd_HHmmss"
    return df.string(from: Date())
}

func sanitizeFilename(_ s: String) -> String {
    let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    return s.unicodeScalars.map { allowed.contains($0) ? Character($0) : "_" }.reduce(into: "") { $0.append($1) }
}

func ensureDir(_ url: URL) throws {
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
}

func write(_ data: Data, to url: URL) throws {
    try data.write(to: url, options: [.atomic])
}

func writeString(_ s: String, to url: URL) throws {
    try s.data(using: .utf8)?.write(to: url, options: [.atomic])
}

func decodeText(data: Data) -> (text: String?, encoding: String) {
    if let s = String(data: data, encoding: .utf8) {
        return (s, "utf-8")
    }
    if let s = String(data: data, encoding: .utf16LittleEndian) {
        return (s, "utf-16le")
    }
    if let s = String(data: data, encoding: .utf16) {
        return (s, "utf-16")
    }
    if let s = String(data: data, encoding: .unicode) {
        return (s, "unicode")
    }
    return (nil, "unknown")
}

func isTextLikeUTI(_ uti: String) -> Bool {
    let t = uti.lowercased()
    if t.contains("text") { return true }
    if t.hasSuffix(".html") || t.hasSuffix(".rtf") { return true }
    if t == "public.utf8-plain-text" || t == "public.utf16-plain-text" { return true }
    if t == "public.html" || t == "public.rtf" { return true }
    if t == "public.url" || t == "public.file-url" { return true }
    return false
}

let args = parseArgs()
let cwd = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
let outRoot: URL
if let outDir = args.outDir {
    outRoot = URL(fileURLWithPath: outDir, relativeTo: cwd).standardizedFileURL
} else {
    outRoot = cwd.appendingPathComponent("clipboard_dump_\(timestampString())", isDirectory: true)
}

let rawDir = outRoot.appendingPathComponent("raw", isDirectory: true)
let decodedDir = outRoot.appendingPathComponent("decoded", isDirectory: true)
let reportURL = outRoot.appendingPathComponent("REPORT.md")

do {
    try ensureDir(outRoot)
    try ensureDir(rawDir)
    try ensureDir(decodedDir)

    let pb = NSPasteboard.general
    let items = pb.pasteboardItems ?? []

    var report = "# Notion 剪切板采集报告\n\n"
    report += "- 采集时间：\(ISO8601DateFormatter().string(from: Date()))\n"
    report += "- 输出目录：`\(outRoot.path)`\n\n"
    report += "## Step 1：原始数据采集（落盘）\n\n"

    report += "- NSPasteboard items 数量：\(items.count)\n\n"

    var allTypes = Set<String>()
    for (idx, item) in items.enumerated() {
        let types = item.types.map { $0.rawValue }
        for t in types { allTypes.insert(t) }
        report += "### Item \(idx)\n\n"
        report += "- types（\(types.count)）：\n"
        for t in types.sorted() {
            report += "  - `\(t)`\n"
        }
        report += "\n"

        for t in item.types {
            let uti = t.rawValue
            let safeUTI = sanitizeFilename(uti)
            let baseName = "item\(idx)_\(safeUTI)"

            // 1) raw
            if let data = item.data(forType: t) {
                let ext: String
                if uti == "com.apple.webarchive" {
                    ext = "webarchive"
                } else if uti == "public.html" {
                    ext = "bin"
                } else if uti == "public.rtf" {
                    ext = "rtf"
                } else {
                    ext = "bin"
                }
                let rawURL = rawDir.appendingPathComponent("\(baseName).\(ext)")
                try write(data, to: rawURL)

                // 2) decoded (text-like)
                if isTextLikeUTI(uti) {
                    let decoded = decodeText(data: data)
                    if let text = decoded.text {
                        let outExt: String
                        if uti == "public.html" { outExt = "html" }
                        else { outExt = "txt" }
                        let decURL = decodedDir.appendingPathComponent("\(baseName).\(outExt)")
                        try writeString(text, to: decURL)

                        report += "- `\(uti)`：raw=`raw/\(baseName).\(ext)`，decoded=`decoded/\(baseName).\(outExt)`（\(decoded.encoding)）\n"
                    } else {
                        report += "- `\(uti)`：raw=`raw/\(baseName).\(ext)`，decoded=失败（\(decoded.encoding)）\n"
                    }
                } else {
                    report += "- `\(uti)`：raw=`raw/\(baseName).\(ext)`\n"
                }
            } else if let s = item.string(forType: t) {
                // Some types may not provide raw data but provide string.
                let decURL = decodedDir.appendingPathComponent("\(baseName).txt")
                try writeString(s, to: decURL)
                report += "- `\(uti)`：raw=无（NSPasteboard 未提供 data），decoded=`decoded/\(baseName).txt`\n"
            } else {
                report += "- `\(uti)`：读取失败（无 data / string）\n"
            }
        }
        report += "\n"
    }

    report += "## 所有出现过的 types（去重，\(allTypes.count)）\n\n"
    for t in allTypes.sorted() {
        report += "- `\(t)`\n"
    }
    report += "\n"

    try writeString(report, to: reportURL)

    // Machine-readable manifest
    let manifestURL = outRoot.appendingPathComponent("manifest.json")
    var manifest: [String: Any] = [
        "created_at": ISO8601DateFormatter().string(from: Date()),
        "out_dir": outRoot.path,
        "item_count": items.count,
        "types": Array(allTypes).sorted(),
    ]
    var itemList: [[String: Any]] = []
    for (idx, item) in items.enumerated() {
        itemList.append(["index": idx, "types": item.types.map { $0.rawValue }.sorted()])
    }
    manifest["items"] = itemList
    let json = try JSONSerialization.data(withJSONObject: manifest, options: [.prettyPrinted, .sortedKeys])
    try write(json, to: manifestURL)

    // Print for automation
    FileHandle.standardOutput.write("OUT_DIR=\(outRoot.path)\n".data(using: .utf8)!)
} catch {
    FileHandle.standardError.write("ERROR: \(error)\n".data(using: .utf8)!)
    exit(1)
}

