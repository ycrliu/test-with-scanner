import axios from 'axios'
import * as micromatch from 'micromatch'
import { Logger } from 'winston'

export interface StatsWebhookPayload {
  eventType: string
  periodKey: string
  measures: Record<string, number>
}

/**
 * Forwards aggregate statistics events to the internal reporting webhook.
 * Only event types matching one of the configured glob patterns are forwarded.
 */
export class StatsWebhookNotifier {
  private readonly maxAttempts = 3

  constructor(
    private webhookUrl: string,
    private forwardedEventPatterns: string[],
    private logger: Logger,
  ) {}

  async notify(payload: StatsWebhookPayload): Promise<boolean> {
    if (!micromatch.isMatch(payload.eventType, this.forwardedEventPatterns)) {
      return false
    }

    const deliveryId = `stats-${Date.now()}-${Math.floor(Math.random() * 1_000_000)}`

    for (let attempt = 1; attempt <= this.maxAttempts; attempt++) {
      try {
        await axios.post(this.webhookUrl, { deliveryId, ...payload })

        return true
      } catch (error) {
        this.logger.warn(
          `Stats webhook delivery ${deliveryId} failed (attempt ${attempt}/${this.maxAttempts}): ${
            (error as Error).message
          }`,
        )

        await this.sleep(attempt * 250)
      }
    }

    return false
  }

  private async sleep(milliseconds: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, milliseconds))
  }
}
