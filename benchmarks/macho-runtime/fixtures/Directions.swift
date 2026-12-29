// No SDK or standard library is needed. Symbols are independent ground
// truth for the descriptor addresses in this development-only library.
public struct Compass {
    public let x: Builtin.Int32
    public let y: Builtin.Int32
}

public enum Bearing {
    case north, south
}

public protocol Labeled {
    func project() -> Bearing
}

extension Compass: Labeled {
    public func project() -> Bearing { .north }
}

public struct Container<Item> {
    public let payload: Item
}

public protocol Source {
    associatedtype Item
    func receive() -> Item
}

extension Container: Source {
    public func receive() -> Item { payload }
}

public struct East {
    public struct Point {
        public let x: Builtin.Int32
    }
}

public enum West {
    public struct Point {
        public let y: Builtin.Int32
    }
}
