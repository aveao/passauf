package zone.ave.passauf.ui

import android.os.Build
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalView
import zone.ave.passauf.ReadState

/** The points in a read that are worth feeling. */
enum class ReadMoment { Quiet, Found, Succeeded, Failed }

/** Which of them [state] is. A saved read has no document in the way of the screen. */
fun readMoment(state: ReadState): ReadMoment = when (state) {
    is ReadState.Editing, is ReadState.WaitingForTag -> ReadMoment.Quiet
    is ReadState.Reading ->
        if (state.stage == "opening") ReadMoment.Quiet else ReadMoment.Found
    is ReadState.Finished -> when {
        state.imported -> ReadMoment.Quiet
        // Lost near the end, a read can still have enough to show. It is the loss that
        // the hand holding the document wants to know about.
        state.tagLost || !state.report.ok -> ReadMoment.Failed
        else -> ReadMoment.Succeeded
    }
}

/**
 * Buzz when the chip is found, when the read is done, and when it fails.
 *
 * The document is usually between the phone and whoever is holding both, so the screen
 * is the last thing they can see. This goes through the view rather than the vibrator:
 * it needs no permission, and follows the phone's own setting for touch feedback.
 */
@Composable
fun ReadHaptics(state: ReadState) {
    val view = LocalView.current
    val moment = readMoment(state)
    // Saved, so that turning the phone over a finished read does not announce it again.
    var last by rememberSaveable { mutableStateOf(ReadMoment.Quiet) }
    LaunchedEffect(moment) {
        if (moment != last) {
            last = moment
            buzz(view, moment)
        }
    }
}

private fun buzz(view: View, moment: ReadMoment) {
    val named = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
    val effect = when (moment) {
        ReadMoment.Quiet -> return
        ReadMoment.Found -> HapticFeedbackConstants.CONTEXT_CLICK
        ReadMoment.Succeeded ->
            if (named) HapticFeedbackConstants.CONFIRM else HapticFeedbackConstants.LONG_PRESS
        ReadMoment.Failed ->
            if (named) HapticFeedbackConstants.REJECT else HapticFeedbackConstants.LONG_PRESS
    }
    view.performHapticFeedback(effect)
}
