import Foundation

/// Minimaler DNS-Parser: Queries lesen, NXDOMAIN-Antworten bauen,
/// A/AAAA-Antworten parsen (inkl. DNS-Namenskompression).
enum DNSProtocol {

    struct Query {
        var transactionID: UInt16
        var name: String
        var isIPv6Question: Bool
        /// Raw-Bytes der Frage (fuer Antwort-Aufbau).
        var questionData: Data
    }

    struct Answer {
        var name: String
        var ipv4: [UInt8]?
        var ipv6: [UInt8]?
    }

    // MARK: - Query parsen

    static func parseQuery(_ data: Data) -> Query? {
        let bytes = [UInt8](data)
        guard bytes.count >= 17 else { return nil }
        let id = (UInt16(bytes[0]) << 8) | UInt16(bytes[1])
        let qdCount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdCount == 1 else { return nil }

        let (name, endOffset) = readName(bytes, offset: 12)
        guard !name.isEmpty, bytes.count >= endOffset + 4 else { return nil }
        let qType = (UInt16(bytes[endOffset]) << 8) | UInt16(bytes[endOffset + 1])
        return Query(
            transactionID: id,
            name: name,
            isIPv6Question: qType == 28,
            questionData: data.subdata(in: 12..<endOffset + 4)
        )
    }

    /// Liest einen (ggf. komprimierten) DNS-Namen. Rueckgabe: Name + Offset nach dem Namen.
    static func readName(_ bytes: [UInt8], offset: Int) -> (String, Int) {
        var labels: [String] = []
        var index = offset
        var jumped = false
        var finalOffset = offset
        var jumps = 0

        while index < bytes.count {
            let length = Int(bytes[index])
            if length == 0 {
                if !jumped { finalOffset = index + 1 }
                break
            }
            if length & 0xC0 == 0xC0 {
                // Kompressions-Pointer
                guard index + 1 < bytes.count, jumps < 16 else { break }
                let pointer = ((length & 0x3F) << 8) | Int(bytes[index + 1])
                if !jumped { finalOffset = index + 2 }
                jumped = true
                jumps += 1
                index = pointer
                continue
            }
            guard index + 1 + length <= bytes.count else { return ("", finalOffset) }
            let label = String(bytes: bytes[(index + 1)..<(index + 1 + length)], encoding: .utf8) ?? ""
            labels.append(label)
            index += 1 + length
        }
        return (labels.joined(separator: "."), finalOffset)
    }

    // MARK: - Antwort bauen

    /// NXDOMAIN-Antwort (RCODE 3) fuer eine Query - die blockierte Domain
    /// "existiert nicht" fuer das Geraeet.
    static func buildNXDOMAIN(query: Data) -> Data {
        let bytes = [UInt8](query)
        guard bytes.count >= 12 else { return Data() }
        var response = Data()
        // Header: ID unverändert, Flags: Response + RD + RA + RCODE 3
        response.append(bytes[0])
        response.append(bytes[1])
        response.append(0x81)
        response.append(0x83)
        response.append(0x00); response.append(0x01) // QDCOUNT = 1
        response.append(0x00); response.append(0x00) // ANCOUNT
        response.append(0x00); response.append(0x00) // NSCOUNT
        response.append(0x00); response.append(0x00) // ARCOUNT
        // Frage unveraendert uebernehmen (bis zum Ende der Nachricht)
        response.append(query.subdata(in: 12..<query.count))
        return response
    }

    // MARK: - Antworten parsen

    /// Parst A/AAAA-Records aus einer DNS-Antwort, um IP->Domain zuzuordnen.
    static func parseAnswers(_ data: Data, queryName: String) -> [Answer] {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return [] }
        let anCount = (UInt16(bytes[6]) << 8) | UInt16(bytes[7])
        guard anCount > 0 else { return [] }

        // Frage-Sektion ueberspringen
        var offset = 12
        _ = readName(bytes, offset: offset)
        guard bytes.count >= offset + 4 else { return [] }
        // readName liefert End-Offset; nochmal sauber auswerten:
        let (_, questionEnd) = readName(bytes, offset: offset)
        offset = questionEnd + 4

        var answers: [Answer] = []
        for _ in 0..<anCount {
            guard offset < bytes.count else { break }
            let (name, afterName) = readName(bytes, offset: offset)
            guard bytes.count >= afterName + 10 else { break }
            let type = (UInt16(bytes[afterName]) << 8) | UInt16(bytes[afterName + 1])
            let rdLength = (UInt16(bytes[afterName + 8]) << 8) | UInt16(bytes[afterName + 9])
            let rDataStart = afterName + 10
            guard bytes.count >= rDataStart + Int(rdLength) else { break }
            let rData = Array(bytes[rDataStart..<(rDataStart + Int(rdLength))])

            var answer = Answer(name: name.isEmpty ? queryName : name, ipv4: nil, ipv6: nil)
            if type == 1 && rdLength == 4 {
                answer.ipv4 = rData
            } else if type == 28 && rdLength == 16 {
                answer.ipv6 = rData
            }
            answers.append(answer)
            offset = rDataStart + Int(rdLength)
        }
        return answers
    }
}
