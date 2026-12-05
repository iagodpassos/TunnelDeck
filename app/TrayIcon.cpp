#include "TrayIcon.h"

#include <QFont>
#include <QGuiApplication>
#include <QPainter>
#include <QPainterPath>
#include <QPalette>

namespace {

// In a 22x22 square, the height of a menu bar icon.
constexpr int Height = 22;

QPainterPath shield()
{
    QPainterPath p;
    p.moveTo(11, 2.5);
    p.cubicTo(13.4, 4.4, 16, 5.2, 18.5, 5.3);
    p.lineTo(18.5, 10.5);
    p.cubicTo(18.5, 14.8, 15.6, 18, 11, 19.8);
    p.cubicTo(6.4, 18, 3.5, 14.8, 3.5, 10.5);
    p.lineTo(3.5, 5.3);
    p.cubicTo(6, 5.2, 8.6, 4.4, 11, 2.5);
    p.closeSubpath();
    return p;
}

QPixmap draw(TrayIcon::Kind kind, const QString &count, int frame, const QColor &color, int scale)
{
    const int width = count.isEmpty() ? Height : Height + 4 + 7 * int(count.size());
    QPixmap pixmap(width * scale, Height * scale);
    pixmap.setDevicePixelRatio(scale);
    pixmap.fill(Qt::transparent);

    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(color, 1.6, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
    const bool outlined = kind == TrayIcon::Kind::Idle || kind == TrayIcon::Kind::Busy;
    painter.setBrush(outlined ? QBrush(Qt::NoBrush) : QBrush(color));
    painter.drawPath(shield());

    if (kind == TrayIcon::Kind::Busy) {
        // filling up from the bottom, a step a frame
        const qreal level = qreal(frame % TrayIcon::BusyFrames + 1) / TrayIcon::BusyFrames;
        const qreal top = 2.5 + (19.8 - 2.5) * (1 - level);
        painter.save();
        painter.setClipRect(QRectF(0, top, Height, Height));
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawPath(shield());
        painter.restore();
    }
    if (kind == TrayIcon::Kind::Input) {
        // three dots, cut out; fainter every other frame
        painter.setCompositionMode(QPainter::CompositionMode_DestinationOut);
        painter.setPen(Qt::NoPen);
        painter.setBrush(QColor(0, 0, 0, frame % 2 == 0 ? 255 : 110));
        for (const qreal x : {7.4, 11.0, 14.6})
            painter.drawEllipse(QPointF(x, 10.6), 1.35, 1.35);
        painter.setCompositionMode(QPainter::CompositionMode_SourceOver);
    }
    if (kind == TrayIcon::Kind::Attention) {
        // cut out, so that it works in a template image
        painter.setCompositionMode(QPainter::CompositionMode_Clear);
        painter.setPen(QPen(Qt::black, 2.2, Qt::SolidLine, Qt::RoundCap));
        painter.drawLine(QPointF(11, 7), QPointF(11, 11.5));
        painter.drawPoint(QPointF(11, 15));
        painter.setCompositionMode(QPainter::CompositionMode_SourceOver);
    }
    if (!count.isEmpty()) {
        QFont font = QGuiApplication::font();
        font.setPixelSize(13);
        font.setWeight(QFont::DemiBold);
        painter.setFont(font);
        painter.setPen(color);
        painter.drawText(QRectF(Height, 0, width - Height, Height), Qt::AlignCenter, count);
    }
    return pixmap;
}

} // namespace

int TrayIcon::frames(Kind kind)
{
    switch (kind) {
    case Kind::Busy:
        return BusyFrames;
    case Kind::Input:
        return InputFrames;
    default:
        return 1;
    }
}

QIcon TrayIcon::make(Kind kind, int connected, int frame)
{
    const QString count = connected > 0 ? QString::number(connected) : QString();
#ifdef Q_OS_MACOS
    // a template image: macOS picks the color
    const QColor color = Qt::black;
#else
    const QColor color = QGuiApplication::palette().color(QPalette::WindowText);
#endif
    QIcon icon;
    for (int scale : {1, 2, 3})
        icon.addPixmap(draw(kind, count, frame, color, scale));
    icon.setIsMask(true);
    return icon;
}
