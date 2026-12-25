package zone.ave.passauf

import android.content.Context

/**
 * The handful of choices that outlive a read.
 *
 * Not everything adjustable belongs here. Whether to read the images is a decision about
 * one document and lives on the form; whether the log records what was on the document
 * is deliberately forgotten when the app closes, so it lives on the form too. What is
 * left are the genuine preferences, and they are kept where preferences go.
 */
class Preferences(context: Context) {

    private val store = context.getSharedPreferences(NAME, Context.MODE_PRIVATE)

    /**
     * Whether to stop the screen being captured while a document is on it.
     *
     * **Off by default, deliberately.** Nothing stops anyone photographing the printed
     * page, and being able to keep a legible copy of what is in your own document is
     * most of the point of this app. Blocking capture is a posture identity-verification
     * vendors adopt for their own reasons, and copying it would be taking something away
     * from the holder to no one's benefit.
     *
     * It is offered because the reasons to want it are real — a shared screen, a phone
     * that syncs its screenshots somewhere, someone else's document — and none of them
     * are ours to weigh.
     *
     * Only asked while [allowSaving] is on. Without it the screen cannot be captured
     * whatever this says, since that is a way of saving too.
     */
    var blockScreenshots: Boolean
        get() = store.getBoolean(BLOCK_SCREENSHOTS, false)
        set(value) = store.edit().putBoolean(BLOCK_SCREENSHOTS, value).apply()

    /**
     * Whether anything can be saved out of the app.
     *
     * Off by default: most people only want to look, and a saved copy of a passport is
     * the one thing here that outlasts the read. While it is off, nothing on screen
     * offers it, and screenshots and selecting text are off as well.
     */
    var allowSaving: Boolean
        get() = store.getBoolean(ALLOW_SAVING, false)
        set(value) = store.edit().putBoolean(ALLOW_SAVING, value).apply()

    private companion object {
        const val NAME = "passauf"
        const val BLOCK_SCREENSHOTS = "blockScreenshots"
        const val ALLOW_SAVING = "allowSaving"
    }
}
