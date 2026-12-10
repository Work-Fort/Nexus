#pragma once

#include <QString>
#include <string>
#include <string_view>

namespace nexusdesktop {

inline std::string toStd(const QString &text) {
    const QByteArray utf8 = text.toUtf8();
    return std::string{utf8.constData(), static_cast<std::size_t>(utf8.size())};
}

inline QString toQ(std::string_view text) {
    return QString::fromUtf8(text.data(), static_cast<qsizetype>(text.size()));
}

}  // namespace nexusdesktop
