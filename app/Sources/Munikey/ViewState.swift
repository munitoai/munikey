import SwiftUI

/// The local state of a view, as `@State` gives it. Newer SDKs make `@State` a macro whose plugin ships only with
/// Xcode, and this wrapper stores the same `State` directly, so the app also builds with the Command Line Tools.
@propertyWrapper
struct ViewState<Value>: DynamicProperty {
    private let storage: State<Value>

    init(wrappedValue: Value) {
        storage = State(initialValue: wrappedValue)
    }

    var wrappedValue: Value {
        get { storage.wrappedValue }
        nonmutating set { storage.wrappedValue = newValue }
    }

    var projectedValue: Binding<Value> { storage.projectedValue }
}
