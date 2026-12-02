import Foundation

enum AppLanguage: String, Codable, CaseIterable, Identifiable {
    case en, ru, es, de, fr, ja
    case zhHans = "zh-Hans"

    var id: Self { self }

    var title: String {
        switch self {
        case .en: "English"
        case .ru: "Русский"
        case .es: "Español"
        case .de: "Deutsch"
        case .fr: "Français"
        case .ja: "日本語"
        case .zhHans: "简体中文"
        }
    }
}

enum L10n {
    private static let resources = Bundle.main.resourceURL
    static let systemLanguage = AppLanguage(
        rawValue: Bundle.main.preferredLocalizations.first ?? ""
    ) ?? .en
    private static let lock = NSLock()
    private static var selectedLanguage = systemLanguage
    private static let bundles = Dictionary(uniqueKeysWithValues: AppLanguage.allCases.compactMap { language in
        localizedBundle(language).map { (language, $0) }
    })

    static var language: AppLanguage { lock.withLock { selectedLanguage } }

    // The GUI follows macOS per-app language preferences. The privileged helper
    // receives the GUI's choice before it starts producing connection events.
    static func use(_ language: AppLanguage) {
        lock.withLock { selectedLanguage = language }
    }

    private static func localizedBundle(_ language: AppLanguage) -> Bundle? {
        guard let url = resources?.appendingPathComponent("\(language.rawValue).lproj") else { return nil }
        return Bundle(url: url)
    }

    static func string(_ message: LocalizedMessage) -> String {
        let current = language
        let fallback = current == .ru ? message.key : bundles[.en]?.localizedString(forKey: message.key, value: nil, table: nil) ?? message.key
        let template = bundles[current]?.localizedString(forKey: message.key, value: fallback, table: nil) ?? fallback
        guard !message.arguments.isEmpty else { return template }
        // Scan the template once so braces in a profile name or an error stay literal.
        var result = ""
        var cursor = template.startIndex
        while let open = template[cursor...].firstIndex(of: "{"),
              let close = template[open...].firstIndex(of: "}") {
            result += template[cursor..<open]
            if let number = Int(template[template.index(after: open)..<close]),
               (1...message.arguments.count).contains(number) {
                result += message.arguments[number - 1]
            } else {
                result += template[open...close]
            }
            cursor = template.index(after: close)
        }
        return result + template[cursor...]
    }
}

struct LocalizedMessage: ExpressibleByStringInterpolation {
    let key: String
    let arguments: [String]

    init(stringLiteral value: String) {
        key = value
        arguments = []
    }

    init(stringInterpolation: StringInterpolation) {
        key = stringInterpolation.key
        arguments = stringInterpolation.arguments
    }

    struct StringInterpolation: StringInterpolationProtocol {
        var key = ""
        var arguments: [String] = []

        init(literalCapacity: Int, interpolationCount: Int) {
            key.reserveCapacity(literalCapacity)
            arguments.reserveCapacity(interpolationCount)
        }

        mutating func appendLiteral(_ text: String) {
            key += text
        }

        mutating func appendInterpolation(_ value: some Any) {
            arguments.append(String(describing: value))
            key += "{\(arguments.count)}"
        }
    }
}

func L(_ message: LocalizedMessage) -> String {
    L10n.string(message)
}
