import Foundation
import AppKit
import Security

// Converts Notion clipboard private JSON (text/_notion-blocks-v3-production)
// into Lark/Feishu Doc clipboard private JSON (docx/record), then writes back
// to NSPasteboard as org.chromium.web-custom-data + public.html/plain.

// MARK: - Args

struct Args {
    var fromDump: String?
    var dryRun: Bool
}

func parseArgs() -> Args {
    var a = Args(fromDump: nil, dryRun: false)
    var i = 1
    let argv = CommandLine.arguments
    while i < argv.count {
        let s = argv[i]
        if s == "--from-dump", i + 1 < argv.count {
            a.fromDump = argv[i + 1]
            i += 2
            continue
        }
        if s == "--dry-run" {
            a.dryRun = true
            i += 1
            continue
        }
        i += 1
    }
    return a
}

// MARK: - Utilities

func align4(_ n: Int) -> Int { (n + 3) & ~3 }

func base36(_ n: Int) -> String {
    precondition(n >= 0)
    let digits = Array("0123456789abcdefghijklmnopqrstuvwxyz")
    if n == 0 { return "0" }
    var x = n
    var out: [Character] = []
    while x > 0 {
        out.append(digits[x % 36])
        x /= 36
    }
    return String(out.reversed())
}

func urlEncode(_ s: String) -> String {
    let allowed = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")
    return s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
}

func randomBase62Id() -> String {
    let chars = Array("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
    var bytes = [UInt8](repeating: 0, count: 16)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    // Interpret as big int and base62 encode.
    var num = bytes.reduce(into: [UInt8]()) { $0.append($1) }
    // Simple base conversion using repeated division.
    var out: [Character] = []
    while !num.allSatisfy({ $0 == 0 }) {
        var carry = 0
        var newNum: [UInt8] = []
        for b in num {
            let v = carry * 256 + Int(b)
            let q = v / 62
            let r = v % 62
            if !newNum.isEmpty || q != 0 { newNum.append(UInt8(q)) }
            carry = r
        }
        out.append(chars[carry])
        num = newNum.isEmpty ? [0] : newNum
        if num.count == 1 && num[0] == 0 { break }
    }
    if out.isEmpty { return "0" }
    return String(out.reversed())
}

// MARK: - Chromium base::Pickle (UTF-16 string) read/write

struct PickleReader {
    let data: Data
    var off: Int
    let end: Int

    mutating func need(_ n: Int) throws {
        if off + n > end {
            throw NSError(domain: "pickle", code: 1, userInfo: [NSLocalizedDescriptionKey: "need \(n) bytes at \(off), end \(end)"])
        }
    }

    mutating func readInt32() throws -> Int32 {
        try need(4)
        let v = data.withUnsafeBytes { ptr in
            ptr.load(fromByteOffset: off, as: Int32.self)
        }
        off += 4
        return Int32(littleEndian: v)
    }

    mutating func readUInt32() throws -> UInt32 {
        try need(4)
        let v = data.withUnsafeBytes { ptr in
            ptr.load(fromByteOffset: off, as: UInt32.self)
        }
        off += 4
        return UInt32(littleEndian: v)
    }

    mutating func readBytes(_ n: Int) throws -> Data {
        try need(n)
        let sub = data.subdata(in: off..<(off + n))
        off += n
        return sub
    }

    mutating func align() {
        off = min(align4(off), end)
    }
}

func parseChromiumWebCustomData(_ data: Data) throws -> [String: String] {
    if data.count < 8 {
        throw NSError(domain: "pickle", code: 2, userInfo: [NSLocalizedDescriptionKey: "buffer too small"])
    }
    var r = PickleReader(data: data, off: 0, end: data.count)
    let payloadSize = Int(try r.readUInt32())
    let start = 4
    let end = (payloadSize > 0 && payloadSize <= data.count - 4) ? (4 + payloadSize) : data.count
    r.off = start
    r = PickleReader(data: data, off: start, end: end)
    let count = Int(try r.readInt32())
    if count < 0 || count > 10_000 {
        throw NSError(domain: "pickle", code: 3, userInfo: [NSLocalizedDescriptionKey: "unreasonable count \(count)"])
    }
    var out: [String: String] = [:]
    for _ in 0..<count {
        let n1 = Int(try r.readInt32())
        if n1 < 0 || n1 > 10_000_000 { throw NSError(domain: "pickle", code: 4, userInfo: [NSLocalizedDescriptionKey: "bad key len"])
        }
        let b1 = try r.readBytes(n1 * 2)
        let key = String(data: b1, encoding: .utf16LittleEndian) ?? ""
        r.align()

        let n2 = Int(try r.readInt32())
        if n2 < 0 || n2 > 200_000_000 { throw NSError(domain: "pickle", code: 5, userInfo: [NSLocalizedDescriptionKey: "bad val len"])
        }
        let b2 = try r.readBytes(n2 * 2)
        let val = String(data: b2, encoding: .utf16LittleEndian) ?? ""
        r.align()
        out[key] = val
    }
    return out
}

func buildChromiumWebCustomData(pairs: [(String, String)]) -> Data {
    var payload = Data()
    func appendInt32(_ v: Int32) {
        var le = v.littleEndian
        payload.append(Data(bytes: &le, count: 4))
    }
    func appendUInt32To(_ data: inout Data, _ v: UInt32) {
        var le = v.littleEndian
        data.append(Data(bytes: &le, count: 4))
    }
    func appendUTF16String(_ s: String) {
        let utf16 = s.data(using: .utf16LittleEndian) ?? Data()
        let charCount = Int32(s.utf16.count)
        appendInt32(charCount)
        payload.append(utf16)
        while payload.count % 4 != 0 { payload.append(0) }
    }

    appendInt32(Int32(pairs.count))
    for (k, v) in pairs {
        appendUTF16String(k)
        appendUTF16String(v)
    }

    var out = Data()
    appendUInt32To(&out, UInt32(payload.count))
    out.append(payload)
    return out
}

// MARK: - Notion parsing

enum NotionMark {
    case bold
    case italic
    case underline
    case strike
    case inlineCode
    case link(String)
}

struct RichRun {
    let text: String
    let marks: [NotionMark]
}

func parseNotionTitleRuns(_ title: Any?) -> [RichRun] {
    guard let arr = title as? [Any] else { return [] }
    var runs: [RichRun] = []
    for segAny in arr {
        guard let seg = segAny as? [Any], let text = seg.first as? String else { continue }
        var marks: [NotionMark] = []
        if seg.count >= 2, let annList = seg[1] as? [Any] {
            for annAny in annList {
                guard let ann = annAny as? [Any], let t = ann.first as? String else { continue }
                switch t {
                case "b": marks.append(.bold)
                case "i": marks.append(.italic)
                case "_": marks.append(.underline)
                case "s": marks.append(.strike)
                case "c": marks.append(.inlineCode)
                case "a":
                    if ann.count >= 2, let url = ann[1] as? String { marks.append(.link(url)) }
                default: break
                }
            }
        }
        runs.append(RichRun(text: text, marks: marks))
    }
    return runs
}

func notionValueTitleRuns(_ value: [String: Any]) -> [RichRun] {
    if let props = value["properties"] as? [String: Any], let title = props["title"] {
        return parseNotionTitleRuns(title)
    }
    return []
}

func notionTodoDone(_ value: [String: Any]) -> Bool {
    guard
        let props = value["properties"] as? [String: Any],
        let checked = props["checked"] as? [Any],
        let first = checked.first as? [Any],
        let marker = first.first as? String
    else {
        return false
    }
    return marker.caseInsensitiveCompare("yes") == .orderedSame || marker.caseInsensitiveCompare("true") == .orderedSame
}

func notionHasVisibleText(_ value: [String: Any]) -> Bool {
    notionValueTitleRuns(value).contains { !$0.text.isEmpty }
}

// MARK: - Lark Doc record builder

struct AttribPool {
    var nextNum: Int
    var numToAttrib: [Int: [String]]
    var attribKeyToNum: [String: Int]

    init(authorId: String?, includeAuthor: Bool = true) {
        if includeAuthor, let authorId {
            self.nextNum = 1
            self.numToAttrib = [0: ["author", authorId]]
            self.attribKeyToNum = ["author=\(authorId)": 0]
        } else {
            self.nextNum = 0
            self.numToAttrib = [:]
            self.attribKeyToNum = [:]
        }
    }

    mutating func ensure(_ name: String, _ value: String) -> Int {
        let key = "\(name)=\(value)"
        if let n = attribKeyToNum[key] { return n }
        let n = nextNum
        nextNum += 1
        numToAttrib[n] = [name, value]
        attribKeyToNum[key] = n
        return n
    }
}

func buildAttributedText(runs: [RichRun], authorId: String) -> (text: String, attribs: String, apool: [String: Any]) {
    var full = ""
    for r in runs { full += r.text }
    if full.isEmpty {
        return ("", "", ["numToAttrib": [:], "nextNum": 0])
    }

    var pool = AttribPool(authorId: authorId)
    var attrib = ""
    for r in runs {
        let len = r.text.count
        if len == 0 { continue }
        var nums: [Int] = [0]
        for m in r.marks {
            switch m {
            case .bold: nums.append(pool.ensure("bold", "true"))
            case .italic: nums.append(pool.ensure("italic", "true"))
            case .underline: nums.append(pool.ensure("underline", "true"))
            case .strike: nums.append(pool.ensure("strikethrough", "true"))
            case .inlineCode: nums.append(pool.ensure("inlineCode", "true"))
            case .link(let url):
                let n = pool.ensure("link", urlEncode(url))
                nums.append(n)
            }
        }
        nums = Array(Set(nums)).sorted()
        attrib += nums.map { "*\($0)" }.joined() + "+" + base36(len)
    }

    let numToAttribObj: [String: Any] = pool.numToAttrib.reduce(into: [:]) { dict, kv in
        dict[String(kv.key)] = kv.value
    }
    let apool: [String: Any] = [
        "numToAttrib": numToAttribObj,
        "nextNum": pool.nextNum,
    ]
    return (full, attrib, apool)
}

func makeTextSnapshot(type: String, runs: [RichRun], authorId: String, parentId: String, extra: [String: Any] = [:]) -> [String: Any] {
    let (full, attribs, apool) = buildAttributedText(runs: runs, authorId: authorId)
    var snap: [String: Any] = [
        "type": type,
        "children": [],
        "comments": [],
        "revisions": [],
        "author": authorId,
        "text": [
            "initialAttributedTexts": [
                "text": ["0": full],
                "attribs": ["0": attribs],
            ],
            "apool": apool,
        ],
        "folded": false,
        "parent_id": parentId,
    ]
    for (k, v) in extra { snap[k] = v }
    return snap
}

func emojiToValue(_ emoji: String) -> String? {
    // Convert first scalar to hex codepoint, e.g. 💡 -> 1f4a1
    guard let scalar = emoji.unicodeScalars.first else { return nil }
    return String(format: "%x", scalar.value)
}

func notionColorToLark(_ notion: String?) -> (bg: String, border: String) {
    // Minimal mapping, extend as needed.
    switch notion ?? "" {
    case "gray_background":
        return ("rgb(245,246,247)", "rgb(239,240,241)")
    default:
        return ("rgb(245,246,247)", "rgb(239,240,241)")
    }
}

func emojiIdHint(_ emoji: String?) -> String {
    // Minimal mapping.
    switch emoji ?? "" {
    case "💡": return "bulb"
    default: return ""
    }
}

// MARK: - Conversion

enum BlockOut {
    case single(recordId: String)
    case grid(recordId: String, leafSelection: [String])
}

func convertNotionToLarkDocxRecord(notionBlocksJSON: String, authorId: String = "0") throws -> (docxRecordJSON: String, debug: [String: Any]) {
    guard let data = notionBlocksJSON.data(using: .utf8) else {
        throw NSError(domain: "notion", code: 1, userInfo: [NSLocalizedDescriptionKey: "invalid utf8 notion json"])
    }
    let rootObj = try JSONSerialization.jsonObject(with: data)
    guard let root = rootObj as? [String: Any], let blocks = root["blocks"] as? [Any] else {
        throw NSError(domain: "notion", code: 2, userInfo: [NSLocalizedDescriptionKey: "unexpected notion schema"])
    }

    let rootId = randomBase62Id()
    var recordMap: [String: Any] = [:]
    var snapshotTypeById: [String: String] = [:]
    var rootChildren: [String] = []
    var allRecordIds: [String] = [] // excluding root, includes internal nodes
    var payloadMap: [String: Any] = [:] // only for snapshot.type == "text"

    func putRecord(_ id: String, snapshot: [String: Any], payloadLevel: Int? = nil) {
        recordMap[id] = ["id": id, "snapshot": snapshot]
        if let t = snapshot["type"] as? String {
            snapshotTypeById[id] = t
            // Lark sample: payloadMap only contains snapshot.type == "text"
            if t == "text" {
                payloadMap[id] = ["level": payloadLevel ?? 1]
            }
        }
    }

    // Root page
    let pageTitleRuns = [RichRun(text: "Pasted content", marks: [])]
    let pageSnap = makeTextSnapshot(type: "page", runs: pageTitleRuns, authorId: authorId, parentId: "", extra: [
        "locked": false,
        "hidden": false,
        "align": "",
        "doc_info": [
            "deleted_editors": NSNull(),
            "option_modified": NSNull(),
            "editors": [authorId],
            "options": ["editors", "edit_time"],
        ],
    ])
    // page snapshot in Lark has children field, we will patch it later.
    putRecord(rootId, snapshot: pageSnap)

    // Track grid leaf selection ids: gridId -> [leafTextId]
    var gridLeafSelections: [String: [String]] = [:]

    func extractBlockMap(_ subtree: [String: Any]) -> [String: [String: Any]] {
        guard let block = subtree["block"] as? [String: Any] else { return [:] }
        var out: [String: [String: Any]] = [:]
        for (k, v) in block {
            if let d = v as? [String: Any], let val = d["value"] as? [String: Any] {
                out[k] = val
            }
        }
        return out
    }

    func buildLeafTextRecord(from value: [String: Any], parentId: String, type: String, payloadLevel: Int = 1) -> String {
        let rid = randomBase62Id()
        let runs = notionValueTitleRuns(value)
        let snap = makeTextSnapshot(type: type, runs: runs.isEmpty ? [RichRun(text: "", marks: [])] : runs, authorId: authorId, parentId: parentId)
        putRecord(rid, snapshot: snap, payloadLevel: payloadLevel)
        allRecordIds.append(rid)
        return rid
    }

    var nextOrderedSequence = 1

    func convertValue(_ value: [String: Any], blockMap: [String: [String: Any]], parentId: String) -> BlockOut? {
        guard let t = value["type"] as? String else { return nil }
        switch t {
        case "sub_header":
            let rid = randomBase62Id()
            let runs = notionValueTitleRuns(value)
            let snap = makeTextSnapshot(type: "heading2", runs: runs, authorId: authorId, parentId: parentId)
            putRecord(rid, snapshot: snap)
            allRecordIds.append(rid)
            return .single(recordId: rid)
        case "text":
            let rid = randomBase62Id()
            let runs = notionValueTitleRuns(value)
            let snap = makeTextSnapshot(type: "text", runs: runs, authorId: authorId, parentId: parentId)
            putRecord(rid, snapshot: snap)
            allRecordIds.append(rid)
            return .single(recordId: rid)
        case "bulleted_list":
            let rid = randomBase62Id()
            let runs = notionValueTitleRuns(value)
            let snap = makeTextSnapshot(type: "bullet", runs: runs, authorId: authorId, parentId: parentId, extra: [
                "level": 1,
                "folded": false,
                "align": "left",
            ])
            putRecord(rid, snapshot: snap)
            allRecordIds.append(rid)
            return .single(recordId: rid)
        case "numbered_list":
            let rid = randomBase62Id()
            let runs = notionValueTitleRuns(value)
            let seqValue = nextOrderedSequence == 1 ? "1" : "auto"
            nextOrderedSequence += 1
            let snap = makeTextSnapshot(type: "ordered", runs: runs, authorId: authorId, parentId: parentId, extra: [
                "level": 1,
                "folded": false,
                "seq": seqValue,
                "align": "left",
            ])
            putRecord(rid, snapshot: snap)
            allRecordIds.append(rid)
            return .single(recordId: rid)
        case "to_do":
            let rid = randomBase62Id()
            let runs = notionValueTitleRuns(value)
            let snap = makeTextSnapshot(type: "todo", runs: runs, authorId: authorId, parentId: parentId, extra: [
                "level": 1,
                "done": notionTodoDone(value),
                "folded": false,
                "align": "",
            ])
            putRecord(rid, snapshot: snap)
            allRecordIds.append(rid)
            return .single(recordId: rid)
        case "quote":
            // Lark: quote_container with one text child
            let containerId = randomBase62Id()
            let childId = randomBase62Id()
            let childRuns = notionValueTitleRuns(value)
            let childSnap = makeTextSnapshot(type: "text", runs: childRuns, authorId: authorId, parentId: containerId)
            putRecord(childId, snapshot: childSnap)
            allRecordIds.append(childId)
            let containerSnap: [String: Any] = [
                "type": "quote_container",
                "children": [childId],
                "comments": [],
                "revisions": [],
                "author": authorId,
                "parent_id": parentId,
            ]
            putRecord(containerId, snapshot: containerSnap)
            allRecordIds.append(containerId)
            return .single(recordId: containerId)
        case "callout":
            let calloutId = randomBase62Id()
            var childIds: [String] = []
            if let content = value["content"] as? [Any] {
                for cidAny in content {
                    guard let cid = cidAny as? String, let childVal = blockMap[cid] else { continue }
                    let childRid = buildLeafTextRecord(from: childVal, parentId: calloutId, type: "text")
                    childIds.append(childRid)
                }
            }

            let fmt = value["format"] as? [String: Any]
            let icon = fmt?["page_icon"] as? String
            let color = fmt?["block_color"] as? String
            let (bg, border) = notionColorToLark(color)
            let snap: [String: Any] = [
                "type": "callout",
                "children": childIds,
                "comments": [],
                "revisions": [],
                "author": authorId,
                "emoji_id": emojiIdHint(icon),
                "emoji_value": emojiToValue(icon ?? "") ?? "",
                "background_color": bg,
                "border_color": border,
                "text_color": "",
                "align": "left",
                "parent_id": parentId,
            ]
            putRecord(calloutId, snapshot: snap)
            allRecordIds.append(calloutId)
            return .single(recordId: calloutId)
        case "toggle":
            let toggleId = randomBase62Id()
            var childIds: [String] = []
            if let content = value["content"] as? [Any] {
                for cidAny in content {
                    guard let cid = cidAny as? String, let childVal = blockMap[cid] else { continue }
                    if let childOut = convertValue(childVal, blockMap: blockMap, parentId: toggleId) {
                        switch childOut {
                        case .single(let rid):
                            childIds.append(rid)
                        case .grid(let rid, _):
                            childIds.append(rid)
                        }
                    }
                }
            }
            let runs = notionValueTitleRuns(value)
            let snap = makeTextSnapshot(type: "text", runs: runs, authorId: authorId, parentId: parentId, extra: [
                "children": childIds,
            ])
            putRecord(toggleId, snapshot: snap)
            allRecordIds.append(toggleId)
            for childId in childIds {
                payloadMap[childId] = ["level": 2]
                if var childRec = recordMap[childId] as? [String: Any],
                   var childSnap = childRec["snapshot"] as? [String: Any],
                   (childSnap["type"] as? String) == "text" {
                    childSnap["text_indent"] = 0
                    childRec["snapshot"] = childSnap
                    recordMap[childId] = childRec
                }
            }
            return .single(recordId: toggleId)
        case "column_list":
            // Notion column_list -> Lark grid with grid_column children.
            let gridId = randomBase62Id()
            var gridColumns: [String] = []
            var leafSelection: [String] = []

            if let content = value["content"] as? [Any] {
                for colIdAny in content {
                    guard let colId = colIdAny as? String, let colVal = blockMap[colId] else { continue }
                    let colRid = randomBase62Id()
                    var colChildren: [String] = []
                    if let ccontent = colVal["content"] as? [Any] {
                        for childIdAny in ccontent {
                            guard let childId = childIdAny as? String, let childVal = blockMap[childId] else { continue }
                            let leaf = buildLeafTextRecord(from: childVal, parentId: colRid, type: "text")
                            colChildren.append(leaf)
                            leafSelection.append(leaf)
                        }
                    }
                    let ratio = ((colVal["format"] as? [String: Any])?["column_ratio"] as? Double) ?? 0.5
                    let colSnap: [String: Any] = [
                        "type": "grid_column",
                        "children": colChildren,
                        "comments": [],
                        "revisions": [],
                        "author": authorId,
                        "parent_id": gridId,
                        "width_ratio": ratio,
                    ]
                    putRecord(colRid, snapshot: colSnap)
                    allRecordIds.append(colRid)
                    gridColumns.append(colRid)
                }
            }

            let gridSnap: [String: Any] = [
                "type": "grid",
                "children": gridColumns,
                "comments": [],
                "revisions": [],
                "author": authorId,
                "parent_id": parentId,
            ]
            putRecord(gridId, snapshot: gridSnap)
            allRecordIds.append(gridId)
            return .grid(recordId: gridId, leafSelection: leafSelection)
        default:
            return nil
        }
    }

    // Convert blocks in the order Notion provides.
    for bAny in blocks {
        guard let b = bAny as? [String: Any], let blockId = b["blockId"] as? String,
              let subtree = b["blockSubtree"] as? [String: Any] else { continue }
        let bm = extractBlockMap(subtree)
        guard let val = bm[blockId] else { continue }
        if (val["type"] as? String) != "numbered_list" {
            nextOrderedSequence = 1
        }
        if let out = convertValue(val, blockMap: bm, parentId: rootId) {
            switch out {
            case .single(let rid):
                rootChildren.append(rid)
            case .grid(let rid, let leafs):
                rootChildren.append(rid)
                gridLeafSelections[rid] = leafs
            }
        }
    }

    // Add a trailing empty text block if the copied range does not already end with one.
    let needsTrailingEmpty: Bool = {
        guard let lastSource = blocks.last as? [String: Any],
              let lastBlockId = lastSource["blockId"] as? String,
              let lastSubtree = lastSource["blockSubtree"] as? [String: Any] else {
            return true
        }
        let lastMap = extractBlockMap(lastSubtree)
        guard let lastValue = lastMap[lastBlockId] else { return true }
        return !((lastValue["type"] as? String) == "text" && !notionHasVisibleText(lastValue))
    }()
    if needsTrailingEmpty {
        let trailingId = randomBase62Id()
        let trailingSnap = makeTextSnapshot(type: "text", runs: [RichRun(text: "", marks: [])], authorId: authorId, parentId: rootId)
        putRecord(trailingId, snapshot: trailingSnap)
        allRecordIds.append(trailingId)
        rootChildren.append(trailingId)
    }

    // Patch root page children and minimal doc_info/text fields (keep as-is but update children)
    if var rootRec = recordMap[rootId] as? [String: Any], var snap = rootRec["snapshot"] as? [String: Any] {
        snap["children"] = rootChildren
        rootRec["snapshot"] = snap
        recordMap[rootId] = rootRec
    }

    // recordIds: mimic Lark sample => only top-level blocks (rootChildren)
    // selection: include top-level blocks except grid; for grid, insert leaf text blocks; blockIds includes grid's id but selection excludes it.
    let recordIds = rootChildren
    var selection: [[String: Any]] = []
    var blockIds: [Int] = []
    var idCounter = 2
    for rid in recordIds {
        let t = snapshotTypeById[rid] ?? ""
        if t == "grid" {
            // 1) reserve an id for the grid itself (in blockIds but not in selection)
            blockIds.append(idCounter)
            idCounter += 1
            // 2) insert leaf selections (ids not in blockIds)
            let leafs = gridLeafSelections[rid] ?? []
            for leaf in leafs {
                selection.append(["id": idCounter, "type": "block", "recordId": leaf])
                idCounter += 1
            }
        } else {
            selection.append(["id": idCounter, "type": "block", "recordId": rid])
            blockIds.append(idCounter)
            idCounter += 1
        }
    }

    let pasteRandomId = UUID().uuidString.lowercased()
    let pasteFlag = UUID().uuidString.lowercased()

    let docxObj: [String: Any] = [
        "isCut": false,
        "rootId": rootId,
        "parentId": rootId,
        "blockIds": blockIds,
        "recordIds": recordIds,
        "recordMap": recordMap,
        "payloadMap": payloadMap,
        "extra": [
            "channel": "saas",
            "pasteRandomId": pasteRandomId,
            "mention_page_title": [:],
            "external_mention_url": [:],
            "isEqualBlockSelection": true,
        ],
        "isKeepQuoteContainer": false,
        "selection": selection,
        "pasteFlag": pasteFlag,
    ]

    let outData = try JSONSerialization.data(withJSONObject: docxObj, options: [.sortedKeys])
    let outStr = String(data: outData, encoding: .utf8) ?? "{}"
    let debug: [String: Any] = [
        "rootId": rootId,
        "rootChildrenCount": rootChildren.count,
        "recordCount": recordMap.count,
        "selectionCount": selection.count,
        "gridCount": gridLeafSelections.count,
    ]
    return (outStr, debug)
}

// MARK: - Read inputs

func readFileIfExists(_ url: URL) -> String? {
    guard let data = try? Data(contentsOf: url) else { return nil }
    return String(data: data, encoding: .utf8) ?? String(data: data, encoding: .utf16LittleEndian)
}

func firstMatch(_ dir: URL, _ suffix: String) -> URL? {
    let fm = FileManager.default
    guard let items = try? fm.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil) else { return nil }
    return items.first(where: { $0.lastPathComponent.contains(suffix) })
}

struct SourcePayload {
    let plain: String
    let html: String
    let chromiumPairs: [String: String]
    let sourceURL: String?
}

func loadFromClipboard() throws -> SourcePayload {
    let pb = NSPasteboard.general
    guard let item = pb.pasteboardItems?.first else {
        throw NSError(domain: "src", code: 1, userInfo: [NSLocalizedDescriptionKey: "clipboard is empty"])
    }
    let plain = item.string(forType: NSPasteboard.PasteboardType("public.utf8-plain-text")) ?? ""
    let html = item.string(forType: .html) ?? ""
    var pairs: [String: String] = [:]
    if let d = item.data(forType: NSPasteboard.PasteboardType("org.chromium.web-custom-data")) {
        pairs = try parseChromiumWebCustomData(d)
    }
    let srcURL: String?
    if let d = item.data(forType: NSPasteboard.PasteboardType("org.chromium.source-url")), let s = String(data: d, encoding: .utf8) {
        srcURL = s
    } else {
        srcURL = nil
    }
    return SourcePayload(plain: plain, html: html, chromiumPairs: pairs, sourceURL: srcURL)
}

func loadFromDump(_ outDir: String) throws -> SourcePayload {
    let root = URL(fileURLWithPath: outDir)
    let rawDir = root.appendingPathComponent("raw", isDirectory: true)
    let decodedDir = root.appendingPathComponent("decoded", isDirectory: true)

    guard let webCustom = firstMatch(rawDir, "org.chromium.web-custom-data.bin") else {
        throw NSError(domain: "src", code: 2, userInfo: [NSLocalizedDescriptionKey: "missing web-custom-data in dump"])
    }
    let pairs = try parseChromiumWebCustomData(try Data(contentsOf: webCustom))

    let plainURL = firstMatch(decodedDir, "public.utf8-plain-text.txt")
    let htmlURL = firstMatch(decodedDir, "public.html.html")
    let plain = plainURL.flatMap { readFileIfExists($0) } ?? ""
    let html = htmlURL.flatMap { readFileIfExists($0) } ?? ""

    let srcURL: String?
    if let u = firstMatch(rawDir, "org.chromium.source-url.bin"),
       let d = try? Data(contentsOf: u),
       let s = String(data: d, encoding: .utf8) {
        srcURL = s
    } else {
        srcURL = nil
    }
    return SourcePayload(plain: plain, html: html, chromiumPairs: pairs, sourceURL: srcURL)
}

// MARK: - Main

let args = parseArgs()
do {
    let src: SourcePayload
    if let d = args.fromDump {
        src = try loadFromDump(d)
    } else {
        src = try loadFromClipboard()
    }

    guard let notionBlocks = src.chromiumPairs.first(where: { $0.key.contains("_notion-blocks") })?.value else {
        throw NSError(domain: "notion", code: 9, userInfo: [NSLocalizedDescriptionKey: "未在 org.chromium.web-custom-data 中找到 Notion 私有键 text/_notion-blocks-*；请先从 Notion 复制"])
    }

    let (docxRecord, debug) = try convertNotionToLarkDocxRecord(notionBlocksJSON: notionBlocks)
    if args.dryRun {
        FileHandle.standardOutput.write(("DEBUG=\(debug)\n" + docxRecord + "\n").data(using: .utf8)!)
        exit(0)
    }

    // Build web-custom-data with docx/record (keep only the key needed for Lark paste)
    let webData = buildChromiumWebCustomData(pairs: [("docx/record", docxRecord)])

    // Write to clipboard
    let pb = NSPasteboard.general
    pb.clearContents()
    let item = NSPasteboardItem()
    item.setData(webData, forType: NSPasteboard.PasteboardType("org.chromium.web-custom-data"))
    if !src.html.isEmpty {
        item.setString(src.html, forType: .html)
    }
    if !src.plain.isEmpty {
        item.setString(src.plain, forType: NSPasteboard.PasteboardType("public.utf8-plain-text"))
    }
    if let u = src.sourceURL, !u.isEmpty {
        item.setString(u, forType: NSPasteboard.PasteboardType("org.chromium.source-url"))
    }
    pb.writeObjects([item])

    FileHandle.standardOutput.write(("OK: 已写入飞书 docx/record 到剪切板；debug=\(debug)\n").data(using: .utf8)!)
} catch {
    FileHandle.standardError.write(("ERROR: \(error)\n").data(using: .utf8)!)
    exit(1)
}
