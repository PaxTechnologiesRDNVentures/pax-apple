// SPDX-License-Identifier: GPL-3.0-only
import XCTest
@testable import PaxCore

/// v0.8.41: the app reads the same update channels, in the same order, as pax-guard
/// (guard/pax_update.py MANIFEST_URLS): the repo's new home, its jsDelivr mirror,
/// www.paxpeace.com, the Codeberg mirror (v0.8.43), then the repo's previous home. All https, all checked against the pinned keys.
final class V0841Tests: XCTestCase {
    func testUpdateChannelsInOrder() {
        XCTAssertEqual(UpdatePolicy.manifestURLs.map(\.absoluteString), [
            "https://github.com/PaxTechnologiesRDNVentures/pax-apple/releases/latest/download/pax-update.json",
            "https://cdn.jsdelivr.net/gh/PaxTechnologiesRDNVentures/pax-apple@releases/pax-update.json",
            "https://www.paxpeace.com/updates/pax-update.json",
            "https://codeberg.org/paxpeace/pax-apple/releases/download/latest/pax-update.json",
            "https://github.com/paxtechnologies/pax-apple/releases/latest/download/pax-update.json",
            "https://cdn.jsdelivr.net/gh/paxtechnologies/pax-apple@releases/pax-update.json",
        ])
        XCTAssertTrue(UpdatePolicy.manifestURLs.allSatisfy { $0.scheme == "https" })
        XCTAssertFalse(UpdatePolicy.publicKeysHex.isEmpty)
    }
}
