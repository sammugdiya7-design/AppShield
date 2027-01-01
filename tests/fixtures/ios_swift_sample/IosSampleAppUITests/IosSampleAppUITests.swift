import XCTest

final class IosSampleAppUITests: XCTestCase {
    override func setUpWithError() throws {
        continueAfterFailure = false
    }

    func testInteractionNavigationResourceAndRestartPersistence() throws {
        let app = XCUIApplication()
        app.launch()

        let statusLabel = app.staticTexts["status_label"]
        XCTAssertTrue(statusLabel.waitForExistence(timeout: 10))
        XCTAssertEqual(statusLabel.label, "APPSHIELD_IOS_READY")

        let configLabel = app.staticTexts["config_label"]
        XCTAssertTrue(configLabel.exists)
        XCTAssertEqual(configLabel.label, "config=v1 checksum=42")

        let actionBtn = app.buttons["action_button"]
        XCTAssertTrue(actionBtn.exists)
        actionBtn.tap()
        XCTAssertEqual(statusLabel.label, "APPSHIELD_IOS_ACTION_OK")

        let counterLabel = app.staticTexts["counter_label"]
        XCTAssertTrue(counterLabel.exists)
        let beforeText = counterLabel.label
        let beforeCount = Int(beforeText.replacingOccurrences(of: "count=", with: "")) ?? 0

        let incBtn = app.buttons["increment_button"]
        incBtn.tap()
        let expectedAfter = "count=\(beforeCount + 1)"
        XCTAssertEqual(counterLabel.label, expectedAfter)

        let detailsLink = app.buttons["details_link"]
        XCTAssertTrue(detailsLink.exists)
        detailsLink.tap()

        let detailLabel = app.staticTexts["detail_label"]
        XCTAssertTrue(detailLabel.waitForExistence(timeout: 5))
        XCTAssertEqual(detailLabel.label, "APPSHIELD_IOS_DETAIL_OK")

        app.navigationBars.buttons.element(boundBy: 0).tap()
        XCTAssertTrue(incBtn.waitForExistence(timeout: 5))

        app.terminate()
        app.launch()

        let restartedCounter = app.staticTexts["counter_label"]
        XCTAssertTrue(restartedCounter.waitForExistence(timeout: 10))
        XCTAssertEqual(restartedCounter.label, expectedAfter)
    }
}
