import Foundation

/// The work as columns of time. Long breaks shrink to two empty columns, and long projects get wider ones.
nonisolated struct Timeline: Equatable {
    /// The end of each column.
    let ends: [Date]
    let activity: [Double]
    var last: Int { ends.count - 1 }

    init(_ dates: [Date]) {
        var length = 600.0, columns: [(slot: Int, count: Int)] = []
        repeat {
            var counts: [Int: Int] = [:]
            dates.forEach { counts[Int(($0.timeIntervalSince1970 / length).rounded(.down)), default: 0] += 1 }
            columns = []
            for slot in counts.keys.sorted() {
                if let before = columns.last?.slot { for step in 1..<max(1, min(3, slot - before)) { columns.append((before + step, 0)) } }
                columns.append((slot, counts[slot]!))
            }
            length *= 2
        } while columns.count > 60
        length /= 2
        let first = columns.first?.slot ?? Int(Date().timeIntervalSince1970 / length)
        if columns.count < 12 { columns = (1...12 - columns.count).reversed().map { (first - $0, 0) } + columns }
        let most = Double(max(4, columns.map(\.count).max() ?? 0))
        ends = columns.map { Date(timeIntervalSince1970: Double($0.slot + 1) * length) }
        activity = columns.map { (Double($0.count) / most).squareRoot() }
    }

    func index(of date: Date) -> Int { ends.firstIndex { date < $0 } ?? last }
}
